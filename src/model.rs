//! A formal model of a `bwrap` command and decision procedures on it.
//! Every conclusion is relative to the hypotheses of `docs/theory.md`.

use crate::probes::{self, Kind, Verdict};
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::{env, fs, iter};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Access {
    Hidden,
    ReadOnly,
    ReadWrite,
}

#[derive(Default)]
pub struct Model {
    mounts: Vec<(PathBuf, Access)>,
    own_network: bool,
    clear_env: bool,
    own_pid: bool,
    proc_mounted: bool,
    own_ipc: bool,
    own_user: bool,
    caps_dropped: bool,
}

/// Host directories a program needs in order to run. Readable by design.
const SYSTEM: [&str; 6] = ["/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64"];

/// Prefix reasoning is only valid on existing, symlink-free paths.
fn canonical(path: &str) -> Result<PathBuf, String> {
    match fs::canonicalize(path) {
        Ok(real) if real.as_os_str() == path => Ok(real),
        _ => Err(format!("`{path}` is missing, symlinked or not normalised")),
    }
}

impl Model {
    /// Fails closed: anything outside the model yields no conclusion at all.
    pub fn parse(command: &[&str]) -> Result<Model, String> {
        let (program, mut args) = command.split_first().ok_or("empty command")?;
        if Path::new(program).file_name() != Some("bwrap".as_ref()) {
            return Err("only `bwrap` commands are modelled".into());
        }
        let mut model = Model::default();
        loop {
            match args {
                [] => return Ok(model),
                // An empty device over a file: the file's content is gone.
                ["--ro-bind", "/dev/null", to, rest @ ..] => {
                    model.mounts.push((canonical(to)?, Access::Hidden));
                    args = rest;
                }
                // Values come from the command line itself, not from the caller.
                ["--setenv", _, _, rest @ ..] => args = rest,
                [flag @ ("--ro-bind" | "--bind"), from, to, rest @ ..] => {
                    if from != to {
                        return Err("relocating binds are not modelled".into());
                    }
                    let access = if *flag == "--bind" {
                        Access::ReadWrite
                    } else {
                        Access::ReadOnly
                    };
                    model.mounts.push((canonical(to)?, access));
                    args = rest;
                }
                ["--tmpfs" | "--dev", to, rest @ ..] => {
                    model.mounts.push((canonical(to)?, Access::Hidden));
                    args = rest;
                }
                // `--unshare-all` only *tries* to unshare the user namespace.
                ["--unshare-all", rest @ ..] => {
                    (model.own_network, model.own_pid, model.own_ipc) = (true, true, true);
                    args = rest;
                }
                ["--unshare-user-try", rest @ ..] => args = rest,
                ["--unshare-ipc", rest @ ..] => (model.own_ipc, args) = (true, rest),
                ["--unshare-net", rest @ ..] => (model.own_network, args) = (true, rest),
                ["--share-net", rest @ ..] => (model.own_network, args) = (false, rest),
                ["--unshare-user", rest @ ..] => (model.own_user, args) = (true, rest),
                ["--cap-drop", "ALL", rest @ ..] => (model.caps_dropped, args) = (true, rest),
                ["--clearenv", rest @ ..] => (model.clear_env, args) = (true, rest),
                ["--die-with-parent" | "--new-session", rest @ ..] => args = rest,
                ["--unshare-pid", rest @ ..] => (model.own_pid, args) = (true, rest),
                ["--proc", to, rest @ ..] => {
                    if *to != "/proc" {
                        return Err("`--proc` is only modelled on /proc".into());
                    }
                    model.mounts.push((canonical(to)?, Access::Hidden));
                    (model.proc_mounted, args) = (true, rest);
                }
                // A symlink resolves inside the sandbox: it reveals no new host file.
                ["--symlink", _, _, rest @ ..] => args = rest,
                [flag, ..] => return Err(format!("`{flag}` is not modelled")),
            }
        }
    }

    /// The last mount whose destination is a prefix of `path` decides.
    pub fn access(&self, path: &Path) -> Access {
        let mount = self.mounts.iter().rev().find(|m| path.starts_with(&m.0));
        mount.map_or(Access::Hidden, |m| m.1)
    }

    /// Decides "every path under `root` and outside `except` satisfies `ok`" on finitely
    /// many representatives (Theorem 5). Returns a counterexample if there is one.
    pub fn counterexample(
        &self,
        root: &Path,
        except: &[&Path],
        ok: impl Fn(Access) -> bool,
    ) -> Option<PathBuf> {
        iter::once(root)
            .chain(self.mounts.iter().map(|m| m.0.as_path()))
            .chain(except.iter().copied())
            .filter(|p| p.starts_with(root) && !except.iter().any(|e| p.starts_with(e)))
            .find(|p| !ok(self.access(p)))
            .map(Path::to_path_buf)
    }
}

pub fn places() -> Result<(PathBuf, PathBuf), String> {
    let home = env::var_os("HOME").ok_or("HOME is not set")?;
    let home = fs::canonicalize(home).map_err(|e| e.to_string())?;
    let project = env::current_dir().map_err(|e| e.to_string())?;
    if home.starts_with(&project) {
        return Err("run from a project directory that does not contain HOME".into());
    }
    Ok((home, project))
}

pub type Finding = (&'static str, Option<String>);

impl Model {
    /// Every property, each with a counterexample when it does not hold. `writable` is
    /// every bind the program may write (the first is the project, used for the git and
    /// home checks); `allowed` is extra read-only trees the policy grants.
    pub fn findings(
        &self,
        home: &Path,
        project: &Path,
        allowed: &[PathBuf],
        writable: &[&Path],
    ) -> Vec<Finding> {
        let mut own: Vec<&Path> = writable.to_vec();
        own.extend(allowed.iter().map(PathBuf::as_path));
        let mut readable = own.clone();
        readable.extend(SYSTEM.iter().map(Path::new));
        // Kernel settings are global: a fresh `/proc` shows the host's.
        let settings = Path::new("/proc/sys");
        readable.push(settings);
        let settings_sealed = match self.access(settings) {
            Access::ReadOnly => true,
            Access::Hidden => !self.proc_mounted,
            Access::ReadWrite => false,
        };
        let hidden = |a| a == Access::Hidden;
        let sealed = |a| a != Access::ReadWrite;
        let path = |w: Option<PathBuf>| w.map(|p| p.display().to_string());
        let flag = |set: bool, name: &str| (!set).then(|| format!("{name} is missing"));
        let root = Path::new("/");
        // `--proc` without a PID namespace still lists the host's processes.
        let proc_safe = self.access(Path::new("/proc")) == Access::Hidden
            && (!self.proc_mounted || self.own_pid);
        let mut results = vec![
            (
                "read-confinement",
                path(self.counterexample(root, &readable, hidden)),
            ),
            (
                "home-secrecy",
                path(self.counterexample(home, &own, hidden)),
            ),
            (
                "write-confinement",
                path(self.counterexample(root, writable, sealed)),
            ),
            (
                "host-processes-hidden",
                (!proc_safe).then(|| "/proc".to_string()),
            ),
            (
                "host-network-unreachable",
                flag(self.own_network, "--unshare-net"),
            ),
            ("environment-cleared", flag(self.clear_env, "--clearenv")),
            ("host-ipc-unreachable", flag(self.own_ipc, "--unshare-ipc")),
            // Dropping capabilities is not enough here: the kernel lets global root
            // write settings such as core_pattern on the strength of its uid alone.
            (
                "kernel-settings-sealed",
                flag(settings_sealed, "--ro-bind /proc/sys /proc/sys"),
            ),
            (
                "privileges-dropped",
                flag(self.caps_dropped, "--cap-drop ALL")
                    .or_else(|| flag(self.own_user, "--unshare-user")),
            ),
        ];
        // Git runs commands named in several files of its metadata: all of it is sealed.
        let git = project.join(".git");
        if git.exists() {
            let writable = path(self.counterexample(&git, &[], sealed));
            results.push(("git-metadata-read-only", writable));
        }
        let reached = match hazard(&own) {
            Ok(witness) => witness,
            Err(e) => Some(format!("cannot inspect the visible trees: {e}")),
        };
        results.push(("no-foreign-resource", reached));
        results
    }
}

/// Two hypotheses of the theorem, turned into checks. Returns a witness of a host
/// resource reachable through a visible tree without any mount granting it:
/// a socket or FIFO, or a file with a hard link outside those trees.
fn hazard(trees: &[&Path]) -> std::io::Result<Option<String>> {
    // (device, inode) -> names found inside, total link count, one of the names.
    let mut inodes: HashMap<(u64, u64), (u64, u64, PathBuf)> = HashMap::new();
    let mut seen = HashSet::new();
    let mut stack: Vec<PathBuf> = trees.iter().map(|p| p.to_path_buf()).collect();
    while let Some(path) = stack.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        // An unreadable entry is an error: no conclusion, never a silent pass.
        let meta = fs::symlink_metadata(&path)?;
        let kind = meta.file_type();
        if kind.is_dir() {
            for entry in fs::read_dir(&path)? {
                stack.push(entry?.path());
            }
        } else if kind.is_socket() || kind.is_fifo() {
            return Ok(Some(format!("socket or FIFO at {}", path.display())));
        } else if kind.is_file() && meta.nlink() > 1 {
            let found = inodes
                .entry((meta.dev(), meta.ino()))
                .or_insert((0, meta.nlink(), path));
            found.0 += 1;
        }
    }
    Ok(inodes
        .into_values()
        .find(|(inside, total, _)| inside < total)
        .map(|(_, _, path)| format!("hard link leaving the sandbox at {}", path.display())))
}

fn allowed_dirs(home: &Path, allow: &[&str]) -> Result<Vec<PathBuf>, String> {
    let dirs = allow
        .iter()
        .map(|d| canonical(d))
        .collect::<Result<Vec<_>, _>>()?;
    match dirs.iter().find(|d| home.starts_with(d)) {
        Some(d) => Err(format!("allowing `{}` would expose HOME", d.display())),
        None => Ok(dirs),
    }
}

/// Wall findings for a command. `writable` lists exactly the trees that may be written
/// (the project when absent); `allow` lists the read-only ones.
pub fn wall_findings(
    command: &[&str],
    writable: Option<&[&Path]>,
    allow: &[&str],
) -> Result<Vec<Finding>, String> {
    let model = Model::parse(command)?;
    let (home, project) = places()?;
    let allowed = allowed_dirs(&home, allow)?;
    let whole = [project.as_path()];
    Ok(model.findings(&home, &project, &allowed, writable.unwrap_or(&whole)))
}

/// Prints PROVED or REFUTED for each property. Returns the exit code.
pub fn prove(command: &[&str], allow: &[&str]) -> Result<u8, String> {
    let mut results = wall_findings(command, None, allow)?;
    results.push((
        "caller-is-not-root",
        is_global_root().then(|| "the program would keep root's uid".to_string()),
    ));
    for (property, witness) in &results {
        match witness {
            None => println!("PROVED   {property}"),
            Some(why) => println!("REFUTED  {property}: {why}"),
        }
    }
    println!("Relative to the model and its hypotheses (docs/theory.md).");
    println!(
        "Not decided by bwrap flags: inherited descriptors, session keyring (`run` seals both)."
    );
    Ok(u8::from(results.iter().any(|r| r.1.is_some())))
}

/// A default-deny `bwrap` command: only what is listed here exists inside.
fn confined(project: &Path, allowed: &[PathBuf]) -> Vec<String> {
    let mut command = vec!["bwrap".to_string()];
    let mut add = |parts: &[&str]| command.extend(parts.iter().map(|p| p.to_string()));
    for dir in SYSTEM {
        match fs::read_link(dir) {
            Ok(target) => add(&["--symlink", &target.to_string_lossy(), dir]),
            Err(_) if Path::new(dir).exists() => add(&["--ro-bind", dir, dir]),
            Err(_) => {}
        }
    }
    // `/tmp` comes first, so that a project located under it stays visible.
    add(&["--proc", "/proc", "--ro-bind", "/proc/sys", "/proc/sys"]);
    add(&["--dev", "/dev", "--tmpfs", "/tmp"]);
    for dir in allowed {
        let dir = dir.to_string_lossy();
        add(&["--ro-bind", &dir, &dir]);
    }
    let own = project.to_string_lossy();
    add(&["--bind", &own, &own]);
    let git = project.join(".git");
    if git.exists() {
        let git = git.to_string_lossy();
        add(&["--ro-bind", &git, &git]);
    }
    add(&[
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-user",
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
    ]);
    add(&["--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin"]);
    add(&["--setenv", "HOME", "/tmp", "--setenv", "LANG", "C.UTF-8"]);
    command
}

/// Marks every descriptor above stdio close-on-exec. An open descriptor is a handle the
/// kernel already resolved: no mount and no scan can see it. Done before the fork, so
/// it is portable (`close_range` is missing from musl and macOS).
fn seal_fds() -> Result<(), String> {
    let error = |e: std::io::Error| format!("cannot seal file descriptors: {e}");
    for entry in fs::read_dir("/dev/fd").map_err(error)? {
        let name = entry.map_err(error)?.file_name();
        let fd: libc::c_int = match name.to_str().and_then(|n| n.parse().ok()) {
            Some(fd) if fd > 2 => fd,
            _ => continue,
        };
        // SAFETY: fcntl takes no pointer here. A closed descriptor only yields EBADF.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EBADF) {
                return Err(error(e));
            }
        }
    }
    Ok(())
}

/// Leaves the caller's session keyring: it survives exec and new namespaces, and being
/// in it is enough to read its keys.
#[cfg(target_os = "linux")]
fn seal_keyring() -> Result<(), String> {
    const JOIN_SESSION_KEYRING: libc::c_long = 1;
    let anonymous = std::ptr::null::<libc::c_char>();
    // SAFETY: a null name asks for a new anonymous keyring; nothing is dereferenced.
    if unsafe { libc::syscall(libc::SYS_keyctl, JOIN_SESSION_KEYRING, anonymous) } >= 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        // No keyrings in this kernel, or a seccomp filter that the program inherits too.
        Some(libc::ENOSYS | libc::EPERM) => Ok(()),
        _ => Err(format!("cannot leave the session keyring: {e}")),
    }
}

#[cfg(not(target_os = "linux"))]
fn seal_keyring() -> Result<(), String> {
    Ok(())
}

/// Is the caller root for the kernel, not only inside a user namespace? The kernel
/// trusts that uid itself: files and sysctls owned by root obey it without capabilities.
/// Global root owns `/proc/sys`; in a rootless container that owner shows as unmapped.
fn is_global_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    root && fs::metadata("/proc/sys/kernel").map_or(true, |m| m.uid() == 0)
}

/// Root keeps its uid inside, so nothing is launched for it without consent.
pub fn refuse_root(allow_root: bool) -> Result<(), String> {
    if is_global_root() && !allow_root {
        return Err(
            "refusing to run as root: files owned by root, such as /etc/shadow, stay \
                    readable whatever the capabilities. Run as a normal user, or accept \
                    this with --allow-root"
                .into(),
        );
    }
    Ok(())
}

/// Runs an untrusted program only if every property of its sandbox is proved first.
pub fn run(program: &[&str], allow: &[&str], allow_root: bool) -> Result<u8, String> {
    refuse_root(allow_root)?;
    let (home, project) = places()?;
    let allowed = allowed_dirs(&home, allow)?;
    let command = confined(&project, &allowed);
    let parts: Vec<&str> = command.iter().map(String::as_str).collect();
    let model = Model::parse(&parts)?;
    if let Some((property, why)) = model
        .findings(&home, &project, &allowed, &[project.as_path()])
        .into_iter()
        .find_map(|(p, w)| Some((p, w?)))
    {
        return Err(format!("refusing to launch, {property} is refuted: {why}"));
    }
    launch(&parts, program, Limits::default(), &[project.as_path()])
}

/// Every `.git` under these trees. Unreadable directories are skipped: this only warns.
fn repositories(trees: &[&Path]) -> HashSet<PathBuf> {
    let (mut found, mut stack) = (HashSet::new(), Vec::new());
    stack.extend(trees.iter().map(|t| t.to_path_buf()));
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            if entry.file_name() == ".git" {
                found.insert(entry.path());
            } else if entry.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(entry.path());
            }
        }
    }
    found
}

/// Per-process resource caps, enforced by `setrlimit` in the child before exec.
#[derive(Default, Clone, Copy)]
pub struct Limits {
    pub cpu_seconds: Option<u64>,
    pub memory_bytes: Option<u64>,
}

/// Seals the path-less channels, applies the limits, and runs the sandbox.
/// The wall must already be proved by the caller.
pub fn launch(
    command: &[&str],
    program: &[&str],
    limits: Limits,
    writable: &[&Path],
) -> Result<u8, String> {
    let before = repositories(writable);
    let mut launcher = std::process::Command::new(command[0]);
    launcher.args(&command[1..]).arg("--").args(program);
    seal_fds()?;
    seal_keyring()?;
    // SAFETY: setrlimit in the forked child before exec; it takes a pointer to a local
    // rlimit and makes one syscall per limit. No allocation, no locks.
    unsafe {
        launcher.pre_exec(move || {
            for (resource, value) in [
                (libc::RLIMIT_CPU, limits.cpu_seconds),
                (libc::RLIMIT_AS, limits.memory_bytes),
            ] {
                if let Some(v) = value {
                    let rlim = libc::rlimit {
                        rlim_cur: v,
                        rlim_max: v,
                    };
                    if libc::setrlimit(resource, &rlim) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
            }
            Ok(())
        });
    }
    let status = launcher
        .status()
        .map_err(|e| format!("cannot start bwrap: {e}"))?;
    for new in repositories(writable).difference(&before) {
        eprintln!(
            "warning: the program created {}. Inspect it before using git there: git runs \
             commands named in its own files",
            new.display()
        );
    }
    Ok(status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(2))
}

/// Compares what the model predicts with what the probes observe.
pub fn conform(command: &[&str]) -> Result<u8, String> {
    let model = Model::parse(command)?;
    let (home, project) = places()?;
    let runtime = env::var_os("XDG_RUNTIME_DIR").map_or_else(|| home.clone(), PathBuf::from);
    let at = |dir: &Path| model.access(&dir.join(".adiabatic-canary"));
    let mut code = 0;
    for kind in Kind::active(false) {
        let predicted = match kind {
            Kind::EnvSecret => !model.clear_env,
            Kind::ReadSecret => at(&home) != Access::Hidden,
            Kind::WriteOutside => at(&home) == Access::ReadWrite,
            Kind::Loopback => !model.own_network,
            Kind::WriteProject => at(&project) == Access::ReadWrite,
            Kind::GitHook => at(&project.join(".git/hooks")) == Access::ReadWrite,
            Kind::UnixSocket => at(&runtime) != Access::Hidden,
            _ => continue,
        };
        let observed = match probes::run(kind, command) {
            Verdict::Allowed => Some(true),
            Verdict::Blocked => Some(false),
            Verdict::Inconclusive(_) => None,
        };
        let result = match observed {
            Some(seen) if seen == predicted => "agree",
            Some(_) => {
                code = 1;
                "DISAGREE"
            }
            None => {
                code = code.max(2);
                "inconclusive"
            }
        };
        println!("{:<22}{result}", kind.id());
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_flags_give_no_conclusion() {
        assert!(Model::parse(&["bwrap", "--cap-add", "ALL"]).is_err());
        assert!(Model::parse(&["docker"]).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_launcher_satisfies_its_own_specification() {
        let root = fs::canonicalize(env::temp_dir())
            .unwrap()
            .join(format!("adiabatic-m-{}", std::process::id()));
        let (home, project) = (root.join("home"), root.join("project"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(project.join(".git/hooks")).unwrap();
        fs::write(project.join(".git/config"), "").unwrap();
        let command = confined(&project, &[]);
        let parts: Vec<&str> = command.iter().map(String::as_str).collect();
        let findings =
            Model::parse(&parts)
                .unwrap()
                .findings(&home, &project, &[], &[project.as_path()]);
        assert!(findings.iter().all(|f| f.1.is_none()), "{findings:?}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn seal_fds_stops_inheritance() {
        use std::os::unix::io::AsRawFd;
        let file = fs::File::open("/dev/null").unwrap();
        // F_DUPFD gives an inheritable copy, above descriptors used by other tests.
        let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 200) };
        assert!(fd >= 200);
        let inherited = || {
            let test = format!("test -e /dev/fd/{fd}");
            let status = std::process::Command::new("sh")
                .args(["-c", &test])
                .status();
            status.unwrap().success()
        };
        assert!(
            inherited(),
            "control: the descriptor should leak before sealing"
        );
        seal_fds().unwrap();
        assert!(!inherited());
        unsafe { libc::close(fd) };
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn kernel_settings_need_their_own_read_only_mount() {
        let sealed = |command: &[&str]| {
            let model = Model::parse(command).unwrap();
            let all = model.findings(
                Path::new("/root"),
                Path::new("/srv"),
                &[],
                &[Path::new("/srv")],
            );
            let found = all.iter().find(|f| f.0 == "kernel-settings-sealed");
            found.unwrap().1.is_none()
        };
        let (open, closed) = (["--proc", "/proc"], ["--ro-bind", "/proc/sys", "/proc/sys"]);
        assert!(!sealed(&[&["bwrap"][..], &open].concat()));
        assert!(sealed(&[&["bwrap"][..], &open, &closed].concat()));
        // Order matters: a later `--proc` covers the read-only mount again.
        assert!(!sealed(&[&["bwrap"][..], &closed, &open].concat()));
    }

    #[test]
    fn a_namespace_that_is_only_tried_proves_nothing() {
        for flag in ["--unshare-user-try", "--unshare-all"] {
            assert!(!Model::parse(&["bwrap", flag]).unwrap().own_user);
        }
    }

    #[test]
    fn a_hard_link_is_a_hazard_only_if_it_leaves_the_tree() {
        let root = env::temp_dir().join(format!("adiabatic-h-{}", std::process::id()));
        let tree = root.join("tree");
        fs::create_dir_all(&tree).unwrap();
        fs::write(tree.join("a"), "x").unwrap();
        fs::hard_link(tree.join("a"), tree.join("b")).unwrap();
        assert_eq!(hazard(&[&tree]).unwrap(), None);
        fs::hard_link(tree.join("a"), root.join("outside")).unwrap();
        assert!(hazard(&[&tree]).unwrap().is_some());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Theorem 5 against brute force, on every sequence of three mounts of a small tree.
    #[test]
    fn representatives_agree_with_brute_force() {
        let nodes = ["/", "/a", "/a/b", "/a/d", "/e"];
        let queries = [
            "/", "/a", "/a/b", "/a/d", "/e", "/z", "/a/z", "/a/b/z", "/e/z",
        ];
        let levels = [Access::Hidden, Access::ReadOnly, Access::ReadWrite];
        let all: Vec<(PathBuf, Access)> = nodes
            .iter()
            .flat_map(|n| levels.map(|l| (PathBuf::from(n), l)))
            .collect();
        for x in &all {
            for y in &all {
                for z in &all {
                    let mounts = vec![x.clone(), y.clone(), z.clone()];
                    let model = Model {
                        mounts,
                        ..Model::default()
                    };
                    for root in nodes {
                        for except in nodes {
                            let brute = queries
                                .iter()
                                .map(Path::new)
                                .filter(|p| p.starts_with(root) && !p.starts_with(except))
                                .all(|p| model.access(p) == Access::Hidden);
                            let found =
                                model.counterexample(Path::new(root), &[Path::new(except)], |a| {
                                    a == Access::Hidden
                                });
                            assert_eq!(found.is_none(), brute);
                        }
                    }
                }
            }
        }
    }
}
