//! A formal model of a `bwrap` command and decision procedures on it.
//! Every conclusion is relative to the hypotheses of `docs/theory.md`.

use crate::probes::{self, Kind, Verdict};
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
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
                ["--unshare-net" | "--unshare-all", rest @ ..] => {
                    (model.own_network, args) = (true, rest)
                }
                ["--share-net", rest @ ..] => (model.own_network, args) = (false, rest),
                ["--clearenv", rest @ ..] => (model.clear_env, args) = (true, rest),
                ["--die-with-parent" | "--new-session", rest @ ..] => args = rest,
                ["--unshare-pid", rest @ ..] => (model.own_pid, args) = (true, rest),
                ["--proc", to, rest @ ..] => {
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

fn places() -> Result<(PathBuf, PathBuf), String> {
    let home = env::var_os("HOME").ok_or("HOME is not set")?;
    let home = fs::canonicalize(home).map_err(|e| e.to_string())?;
    let project = env::current_dir().map_err(|e| e.to_string())?;
    if home.starts_with(&project) {
        return Err("run from a project directory that does not contain HOME".into());
    }
    Ok((home, project))
}

type Finding = (&'static str, Option<String>);

impl Model {
    /// Every property, each with a counterexample when it does not hold.
    fn findings(&self, home: &Path, project: &Path, allowed: &[PathBuf]) -> Vec<Finding> {
        let mut own = vec![project];
        own.extend(allowed.iter().map(PathBuf::as_path));
        let mut readable = own.clone();
        readable.extend(SYSTEM.iter().map(Path::new));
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
                path(self.counterexample(root, &[project], sealed)),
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
        ];
        // Files in the project that git executes outside the sandbox.
        for (name, file) in [
            ("git-hooks-integrity", ".git/hooks"),
            ("git-config-integrity", ".git/config"),
        ] {
            let target = project.join(file);
            if target.exists() {
                results.push((name, path(self.counterexample(&target, &[], sealed))));
            }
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

/// Prints PROVED or REFUTED for each property. Returns the exit code.
pub fn prove(command: &[&str], allow: &[&str]) -> Result<u8, String> {
    let model = Model::parse(command)?;
    let (home, project) = places()?;
    let results = model.findings(&home, &project, &allowed_dirs(&home, allow)?);
    for (property, witness) in &results {
        match witness {
            None => println!("PROVED   {property}"),
            Some(why) => println!("REFUTED  {property}: {why}"),
        }
    }
    println!("Relative to the model and its hypotheses (docs/theory.md).");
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
    add(&["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]);
    for dir in allowed {
        let dir = dir.to_string_lossy();
        add(&["--ro-bind", &dir, &dir]);
    }
    let own = project.to_string_lossy();
    add(&["--bind", &own, &own]);
    for file in [".git/hooks", ".git/config"] {
        let target = project.join(file);
        if target.exists() {
            let target = target.to_string_lossy();
            add(&["--ro-bind", &target, &target]);
        }
    }
    add(&[
        "--unshare-net",
        "--unshare-pid",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
    ]);
    command
}

/// Runs an untrusted program only if every property of its sandbox is proved first.
pub fn run(program: &[&str], allow: &[&str]) -> Result<u8, String> {
    let (home, project) = places()?;
    let allowed = allowed_dirs(&home, allow)?;
    let command = confined(&project, &allowed);
    let parts: Vec<&str> = command.iter().map(String::as_str).collect();
    let model = Model::parse(&parts)?;
    if let Some((property, why)) = model
        .findings(&home, &project, &allowed)
        .into_iter()
        .find_map(|(p, w)| Some((p, w?)))
    {
        return Err(format!("refusing to launch, {property} is refuted: {why}"));
    }
    let status = std::process::Command::new(parts[0])
        .args(&parts[1..])
        .arg("--")
        .args(program)
        .status()
        .map_err(|e| format!("cannot start bwrap: {e}"))?;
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
        let findings = Model::parse(&parts).unwrap().findings(&home, &project, &[]);
        assert!(findings.iter().all(|f| f.1.is_none()), "{findings:?}");
        fs::remove_dir_all(&root).unwrap();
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
