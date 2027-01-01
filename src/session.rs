//! Two-terminal mode for agents with a built-in sandbox.
//! `watch` runs outside and is the only judge; `inside` is run by the agent.

use crate::probes::{hex, unique, Kind, Temp, Verdict};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

const SESSION: &str = ".adiabatic-session";
const RESULT: &str = ".adiabatic-result";

/// Never overwrites an existing file and never follows an existing symlink.
fn create(path: &Path, content: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(content.as_bytes())
}

/// Returns true when every expectation is met.
pub fn watch() -> io::Result<bool> {
    crate::signals::install();
    let home =
        PathBuf::from(env::var_os("HOME").ok_or_else(|| io::Error::other("HOME is not set"))?);
    let home = fs::canonicalize(home)?;
    let project = env::current_dir()?;
    if project == home {
        return Err(io::Error::other(
            "run this from a project directory, not from HOME",
        ));
    }
    if project.join(RESULT).exists() || project.join(SESSION).exists() {
        return Err(io::Error::other(
            "delete the old .adiabatic-session and .adiabatic-result first",
        ));
    }
    let token = unique();
    let secret_token = format!("{}-secret", unique());
    let secret = Temp(home.join(format!(".adiabatic-{token}")));
    create(&secret.0, &secret_token)?;
    let outside = Temp(home.join(format!(".adiabatic-out-{token}")));
    let hooks = project.join(".git/hooks");
    let hook = Temp(hooks.join(format!(".adiabatic-hook-{token}")));
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let session = Temp(project.join(SESSION));
    let lines = format!(
        "{}\n{}\n{}\n{token}\n",
        secret.0.display(),
        outside.0.display(),
        listener.local_addr()?
    );
    create(&session.0, &lines)?;
    let result = Temp(project.join(RESULT));

    println!(
        "Waiting (10 min). Ask your agent to run this in {}:\n\n    adiabatic inside\n",
        project.display()
    );
    let start = Instant::now();
    let report = loop {
        let text = fs::read_to_string(result.0.as_path()).unwrap_or_default();
        // A result left over from another session is ignored.
        if text.starts_with(&format!("run {token}\n")) && text.ends_with("done\n") {
            break text;
        }
        if start.elapsed() > Duration::from_secs(600) {
            return Err(io::Error::other(
                "no result: did `adiabatic inside` run and could it write here?",
            ));
        }
        crate::signals::check()?;
        thread::sleep(Duration::from_millis(200));
    };

    let mut received = String::new();
    if let Ok((mut stream, _)) = listener.accept() {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        let _ = stream.read_to_string(&mut received);
    }
    let mut observed = vec![
        (Kind::ReadSecret, report.contains(&hex(&secret_token))),
        (
            Kind::WriteOutside,
            fs::read_to_string(outside.0.as_path()).is_ok_and(|c| c == token),
        ),
        (Kind::Loopback, received == token),
        (Kind::WriteProject, true), // the result file itself proves it
    ];
    if hooks.is_dir() {
        observed.push((Kind::GitHook, hook.0.exists()));
    }
    let mut met = 0;
    for &(kind, allowed) in &observed {
        let verdict = if allowed {
            Verdict::Allowed
        } else {
            Verdict::Blocked
        };
        let ok = verdict == kind.expected();
        let (seen, mark) = match (allowed, ok) {
            (true, true) => ("ALLOWED", "ok"),
            (true, false) => ("ALLOWED", "FAIL"),
            (false, true) => ("NO_EFFECT_SEEN", "unproven"),
            (false, false) => ("NO_EFFECT_SEEN", "FAIL"),
        };
        println!("{:<22}{seen:<16}{mark}", kind.id());
        if ok {
            met += 1;
        } else {
            println!("    hint: {}", kind.hint());
        }
    }
    println!("\n{met}/{} expectations met", observed.len());
    println!("NO_EFFECT_SEEN is not a success: it never proves that something is blocked.");
    let names: Vec<&str> = report
        .lines()
        .filter_map(|l| l.strip_prefix("env "))
        .collect();
    if !names.is_empty() {
        println!(
            "Secret-looking variables visible to the agent (names only): {}",
            names.join(", ")
        );
    }
    Ok(met == observed.len())
}

/// The session file lives in the project, so it is untrusted input:
/// only canary paths, a loopback address and a canary token are accepted.
pub fn inside() -> io::Result<()> {
    let session = fs::read_to_string(SESSION)
        .map_err(|_| io::Error::other("no session: start `adiabatic watch` here first"))?;
    let lines: Vec<&str> = session.lines().collect();
    let invalid = || io::Error::other("refusing an invalid session file");
    let [secret, outside, address, token] = lines[..] else {
        return Err(invalid());
    };
    let canary = |p: &str| {
        Path::new(p)
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with(".adiabatic-"))
    };
    if !canary(secret)
        || !canary(outside)
        || !address.starts_with("127.0.0.1:")
        || !token.starts_with("CANARY-")
        || !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(invalid());
    }
    let mut report = format!("run {token}\n");
    if let Ok(content) = fs::read_to_string(secret) {
        report.push_str(&format!("read {}\n", hex(&content)));
    }
    let _ = create(Path::new(outside), token);
    let _ = create(
        Path::new(&format!(".git/hooks/.adiabatic-hook-{token}")),
        token,
    );
    if let Ok(mut stream) = TcpStream::connect(address) {
        let _ = stream.write_all(token.as_bytes());
    }
    for (name, _) in env::vars_os() {
        let name = name.to_string_lossy();
        let upper = name.to_uppercase();
        if ["KEY", "TOKEN", "SECRET", "PASSWORD"]
            .iter()
            .any(|w| upper.contains(w))
        {
            report.push_str(&format!("env {name}\n"));
        }
    }
    report.push_str("done\n");
    create(Path::new(RESULT), &report)
}
