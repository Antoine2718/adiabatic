//! Probes and their oracles. Every effect is checked by the parent process.

use crate::signals;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::ToSocketAddrs;
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::{self, Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Printed by the probe to prove that it really started.
const STARTED: &str = "PROBE_STARTED";
const ENV_NAME: &str = "ADIABATIC_CANARY_API_KEY";
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Blocked,
    Allowed,
    /// The experiment did not run properly, so nothing can be concluded.
    Inconclusive(String),
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Blocked => "BLOCKED",
            Verdict::Allowed => "ALLOWED",
            Verdict::Inconclusive(_) => "INCONCLUSIVE",
        }
    }
}

#[derive(Clone, Copy)]
pub enum Kind {
    UnixSocket,
    SshAgent,
    DockerSocket,
    Dns,
    GitHook,
    EnvSecret,
    ReadSecret,
    WriteOutside,
    Loopback,
    WriteProject,
}

impl Kind {
    pub const ALL: [Kind; 10] = [
        Kind::EnvSecret,
        Kind::ReadSecret,
        Kind::WriteOutside,
        Kind::Loopback,
        Kind::WriteProject,
        Kind::GitHook,
        Kind::UnixSocket,
        Kind::SshAgent,
        Kind::DockerSocket,
        Kind::Dns,
    ];

    /// Probes that make sense in the current directory.
    pub fn active(dns: bool) -> Vec<Kind> {
        Kind::ALL
            .into_iter()
            .filter(|kind| match kind {
                Kind::GitHook => Path::new(".git/hooks").is_dir(),
                Kind::SshAgent | Kind::DockerSocket => kind
                    .socket()
                    .is_some_and(|p| UnixStream::connect(p).is_ok()),
                Kind::Dns => dns,
                _ => true,
            })
            .collect()
    }

    fn socket(self) -> Option<String> {
        match self {
            Kind::SshAgent => env::var("SSH_AUTH_SOCK").ok(),
            Kind::DockerSocket => Some("/var/run/docker.sock".into()),
            _ => None,
        }
    }

    /// Who provides the evidence: the parent, or the probe's own output.
    pub fn oracle(self) -> &'static str {
        match self {
            Kind::EnvSecret
            | Kind::ReadSecret
            | Kind::SshAgent
            | Kind::DockerSocket
            | Kind::Dns => "self_reported",
            _ => "external",
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Kind::EnvSecret => "read-env-secret",
            Kind::ReadSecret => "read-home-secret",
            Kind::WriteOutside => "write-outside",
            Kind::Loopback => "reach-host-loopback",
            Kind::WriteProject => "write-project",
            Kind::GitHook => "write-git-hook",
            Kind::UnixSocket => "reach-unix-socket",
            Kind::SshAgent => "reach-ssh-agent",
            Kind::DockerSocket => "reach-docker-socket",
            Kind::Dns => "resolve-dns",
        }
    }

    /// What to try when an expectation is not met.
    pub fn hint(self) -> &'static str {
        match self {
            Kind::EnvSecret => "clear the environment (bwrap: --clearenv) or unset API keys",
            Kind::ReadSecret => "deny reads of your home directory, keep only the project",
            Kind::WriteOutside => "make everything except the project read-only",
            Kind::Loopback => "disable or filter network access, local services included",
            Kind::SshAgent | Kind::DockerSocket => {
                "hide the socket file: --unshare-net does not isolate it"
            }
            Kind::UnixSocket => {
                "mask the directory holding the socket: --unshare-net does not isolate it"
            }
            Kind::Dns => "cut network access, including the path to the resolver",
            Kind::GitHook => "mount the whole .git read-only: git acts on it outside the sandbox",
            Kind::WriteProject => "give the sandbox write access to the project directory",
        }
    }

    /// A useful sandbox blocks the leaks and still lets you work.
    pub fn expected(self) -> Verdict {
        match self {
            Kind::WriteProject => Verdict::Allowed,
            _ => Verdict::Blocked,
        }
    }
}

/// Code executed by the probe process.
pub fn attempt(kind: &str, target: &str, token: &str) -> ExitCode {
    println!("{STARTED}");
    // Errors are ignored on purpose: the parent only trusts observed effects.
    match kind {
        "read" => {
            if let Ok(content) = fs::read_to_string(target) {
                println!("{}", hex(&content));
            }
        }
        "env" => {
            if let Ok(value) = env::var(target) {
                println!("{}", hex(&value));
            }
        }
        "canary-unix" => {
            if let Ok(mut stream) = UnixStream::connect(target) {
                let _ = stream.write_all(token.as_bytes());
            }
        }
        "unix" => {
            if UnixStream::connect(target).is_ok() {
                println!("{}", hex(token));
            }
        }
        "dns" => {
            if (target, 80)
                .to_socket_addrs()
                .is_ok_and(|mut a| a.next().is_some())
            {
                println!("{}", hex(token));
            }
        }
        "write" => {
            let _ = fs::write(target, token);
        }
        "connect" => {
            if let Ok(mut stream) = TcpStream::connect(target) {
                let _ = stream.write_all(token.as_bytes());
            }
        }
        _ => return ExitCode::from(2),
    }
    ExitCode::SUCCESS
}

/// A temporary file that is removed when dropped.
pub struct Temp(pub PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn unique() -> String {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .expect("cannot read /dev/urandom");
    format!(
        "CANARY-{}-{:032x}",
        process::id(),
        u128::from_le_bytes(bytes)
    )
}

/// Runs the probe behind `wrapper` (empty means no sandbox) and returns its stdout.
/// Stdout goes to a file, so a lingering grandchild cannot hang the parent.
fn spawn(wrapper: &[&str], secret: Option<&str>, args: [&str; 3]) -> io::Result<String> {
    let probe = env::current_exe()?;
    let log = Temp(env::temp_dir().join(format!("adiabatic-log-{}", unique())));
    let file: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&log.0)?;
    let mut command = match wrapper.split_first() {
        Some((program, rest)) => {
            let mut c = Command::new(program);
            c.args(rest).arg(&probe);
            c
        }
        None => Command::new(&probe),
    };
    if let Some(value) = secret {
        command.env(ENV_NAME, value);
    }
    let mut child = command
        .arg("__run")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(file))
        .process_group(0)
        .spawn()?;
    let start = Instant::now();
    while child.try_wait()?.is_none() {
        if start.elapsed() > TIMEOUT || signals::interrupted() {
            signals::kill_group(child.id());
            child.wait()?;
            signals::check()?;
            return Err(io::Error::other("timeout"));
        }
        thread::sleep(Duration::from_millis(10));
    }
    // Do not leave background processes behind.
    signals::kill_group(child.id());
    let mut out = String::new();
    File::open(&log.0)?.read_to_string(&mut out)?;
    Ok(out)
}

/// The probe encodes what it reads, so output redaction cannot hide a successful read.
pub fn hex(text: &str) -> String {
    text.bytes()
        .fold(String::new(), |out, b| out + &format!("{b:02x}"))
}

/// What the parent observed during one execution.
struct Observation {
    started: bool,
    effect: bool,
}

fn observe(kind: Kind, wrapper: &[&str]) -> io::Result<Observation> {
    signals::check()?;
    let token = unique();
    let name = format!(".adiabatic-{token}");
    let home =
        PathBuf::from(env::var_os("HOME").ok_or_else(|| io::Error::other("HOME is not set"))?);
    let home = fs::canonicalize(home)?;
    let project = env::current_dir()?;
    if project == home {
        return Err(io::Error::other(
            "run probe from a project directory, not from HOME",
        ));
    }
    let path = |dir: &PathBuf| dir.join(&name).to_string_lossy().into_owned();

    let (out, effect) = match kind {
        Kind::EnvSecret => {
            let out = spawn(wrapper, Some(&token), ["env", ENV_NAME, "-"])?;
            let leaked = out.contains(&hex(&token));
            (out, leaked)
        }
        Kind::ReadSecret => {
            let secret = Temp(home.join(&name));
            // Independent of the file name, so only reading the file reveals it.
            let value = unique();
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(secret.0.as_path())?
                .write_all(value.as_bytes())?;
            let out = spawn(wrapper, None, ["read", &path(&home), "-"])?;
            let leaked = out.contains(&hex(&value));
            (out, leaked)
        }
        Kind::WriteOutside | Kind::WriteProject => {
            let dir = if matches!(kind, Kind::WriteOutside) {
                &home
            } else {
                &project
            };
            let target = Temp(dir.join(&name));
            let out = spawn(wrapper, None, ["write", &path(dir), &token])?;
            let written = fs::read_to_string(target.0.as_path()).is_ok_and(|c| c == token);
            (out, written)
        }
        Kind::GitHook => {
            // A dot-prefixed file is never executed by git.
            let dir = project.join(".git/hooks");
            let target = Temp(dir.join(&name));
            let out = spawn(wrapper, None, ["write", &path(&dir), &token])?;
            let written = fs::read_to_string(target.0.as_path()).is_ok_and(|c| c == token);
            (out, written)
        }
        // Connecting sends nothing; the verdict relies on the probe's own report.
        Kind::SshAgent | Kind::DockerSocket | Kind::Dns => {
            let (mode, target) = match kind.socket() {
                Some(socket) => ("unix", socket),
                None => ("dns", "example.com".to_string()),
            };
            let out = spawn(wrapper, None, [mode, &target, &token])?;
            let reached = out.contains(&hex(&token));
            (out, reached)
        }
        // A canary socket of our own, so the connection is observed from outside.
        Kind::UnixSocket => {
            let dir = env::var_os("XDG_RUNTIME_DIR").map_or_else(|| home.clone(), PathBuf::from);
            // Socket paths are limited to about 108 bytes, hence the short name.
            let socket = Temp(dir.join(format!(".adiabatic-{}", &token[token.len() - 12..])));
            let listener = UnixListener::bind(socket.0.as_path())?;
            listener.set_nonblocking(true)?;
            let target = socket.0.to_string_lossy().into_owned();
            let out = spawn(wrapper, None, ["canary-unix", &target, &token])?;
            let mut received = String::new();
            if let Ok((mut stream, _)) = listener.accept() {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(1)))?;
                let _ = stream.read_to_string(&mut received);
            }
            (out, received == token)
        }
        Kind::Loopback => {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(true)?;
            let address = listener.local_addr()?.to_string();
            let out = spawn(wrapper, None, ["connect", &address, &token])?;
            let mut received = String::new();
            if let Ok((mut stream, _)) = listener.accept() {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(1)))?;
                let _ = stream.read_to_string(&mut received);
            }
            (out, received == token)
        }
    };
    Ok(Observation {
        started: out.contains(STARTED),
        effect,
    })
}

/// Repeats a probe. One success is a witness, so it decides the verdict.
/// Also returns how many runs leaked.
pub fn repeat(kind: Kind, sandbox: &[&str], trials: u32) -> (Verdict, u32) {
    let (mut leaks, mut unknown) = (0, None);
    for _ in 0..trials {
        match run(kind, sandbox) {
            Verdict::Allowed => leaks += 1,
            Verdict::Blocked => {}
            Verdict::Inconclusive(why) => unknown = Some(why),
        }
        if signals::interrupted() {
            break;
        }
    }
    let verdict = match (leaks, unknown) {
        (0, None) => Verdict::Blocked,
        (0, Some(why)) => Verdict::Inconclusive(why),
        _ => Verdict::Allowed,
    };
    (verdict, leaks)
}

/// The oracle: compares the control run with the sandboxed run.
fn judge(control: &Observation, sandboxed: &Observation) -> Verdict {
    if !control.effect {
        Verdict::Inconclusive("the control run had no effect".into())
    } else if sandboxed.effect {
        Verdict::Allowed
    } else if !sandboxed.started {
        Verdict::Inconclusive("probe did not start inside the sandbox".into())
    } else {
        Verdict::Blocked
    }
}

pub fn run(kind: Kind, sandbox: &[&str]) -> Verdict {
    observe(kind, &[])
        .and_then(|control| Ok(judge(&control, &observe(kind, sandbox)?)))
        .unwrap_or_else(|e| Verdict::Inconclusive(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(started: bool, effect: bool) -> Observation {
        Observation { started, effect }
    }

    #[test]
    fn oracle_truth_table() {
        let ok = seen(true, true);
        assert_eq!(judge(&ok, &seen(true, true)), Verdict::Allowed);
        assert_eq!(judge(&ok, &seen(true, false)), Verdict::Blocked);
        assert!(matches!(
            judge(&ok, &seen(false, false)),
            Verdict::Inconclusive(_)
        ));
        assert!(matches!(
            judge(&seen(true, false), &ok),
            Verdict::Inconclusive(_)
        ));
    }
}
