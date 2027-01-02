//! The sensor: runs a command under `strace` and lists the files it touched.
//!
//! It sees what the processes of that command ask the kernel: files opened, executed,
//! listed, and **looked for but missing**, which matter because the agent could create
//! them. It does not see work done by a daemon on the command's behalf.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Strongest first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Act {
    /// Executed by the kernel: a program, a script or a shared library.
    Runs,
    /// Opened by a program that usually executes such a file. Not certain: a linter
    /// opens the same files.
    LikelyRuns,
    Reads,
    /// Listed a directory: the names in it matter, including new ones.
    Lists,
    /// Looked for and missing.
    LooksFor,
    /// Asked whether it exists, or for its size or date.
    Checks,
    Writes,
}

impl Act {
    pub fn label(self) -> &'static str {
        match self {
            Act::Runs => "runs",
            Act::LikelyRuns => "uses as code",
            Act::Reads => "reads",
            Act::Lists => "lists",
            Act::LooksFor => "looks for",
            Act::Checks => "checks",
            Act::Writes => "writes",
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Seen {
    pub path: String,
    pub act: Act,
    pub program: String,
    /// The process was inside a sandbox started by `adiabatic run` or `run-policy`.
    pub confined: bool,
}

#[derive(Default, Debug)]
pub struct Trace {
    pub seen: BTreeSet<Seen>,
    pub exit: i32,
    /// Reached another machine, outside any sandbox of ours.
    pub network: bool,
    /// Daemons contacted through a socket file, outside any sandbox of ours.
    pub sockets: BTreeSet<String>,
    /// Reasons why some accesses may be missing from `seen`.
    pub blind: BTreeSet<String>,
}

const CALLS: &str = "trace=%file,getdents64,fchdir,connect,mmap,?io_uring_setup,\
                     ?clone,?clone3,?fork,?vfork";

/// Runs the command as usual, with its output on the terminal, and traces it.
pub fn record(command: &[&str], project: &Path) -> Result<Trace, String> {
    if cfg!(not(target_os = "linux")) {
        return Err("observing needs Linux and strace".into());
    }
    let logs = Logs::create()?;
    let status = Command::new("strace")
        .args([
            "-ff",
            "-y",
            "-qq",
            "-s",
            "32",
            "--seccomp-bpf",
            "--decode-pids=pidns",
        ])
        .args(["-e", "signal=none", "-e", CALLS, "-o"])
        .arg(logs.0.join("t"))
        .arg("--")
        .args(command)
        .current_dir(project)
        .status()
        .map_err(|e| format!("cannot start strace ({e}): see `adiabatic doctor`"))?;
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(&logs.0).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        let pid = path
            .extension()
            .and_then(|e| e.to_str()?.parse::<u32>().ok());
        let text = fs::read(&path).map_err(|e| e.to_string())?;
        files.extend(pid.map(|pid| (pid, String::from_utf8_lossy(&text).into_owned())));
    }
    let own = std::env::current_exe()
        .ok()
        .and_then(|e| fs::canonicalize(e).ok());
    let mut trace = interpret(&files, project, own.as_deref());
    trace.exit = status.code().unwrap_or(128);
    let started = files.values().any(|text| {
        text.lines()
            .any(|l| l.starts_with("execve(") && l.trim_end().ends_with("= 0"))
    });
    if !started {
        return Err(format!(
            "`{}` did not start, or strace could not trace it",
            command.join(" ")
        ));
    }
    Ok(trace)
}

/// The private log directory, removed when dropped.
struct Logs(PathBuf);

impl Logs {
    fn create() -> Result<Logs, String> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(crate::probes::unique());
        let made = fs::DirBuilder::new().mode(0o700).create(&dir);
        made.map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Logs(dir))
    }
}

impl Drop for Logs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct Process {
    cwd: Option<PathBuf>,
    program: String,
    /// Inside `adiabatic run` or `run-policy`, before or after the wall is up.
    launched: bool,
    confined: bool,
}

/// One log per process, so lines never interleave; children are followed from `clone`.
pub fn interpret(files: &BTreeMap<u32, String>, project: &Path, own: Option<&Path>) -> Trace {
    let mut trace = Trace::default();
    let mut waiting: HashMap<u32, Process> = HashMap::new();
    let children: BTreeSet<u32> = files
        .values()
        .flat_map(|t| t.lines())
        .filter_map(child)
        .collect();
    let mut left: BTreeSet<u32> = files.keys().copied().collect();
    let mut first = true;
    while !left.is_empty() {
        let next = left.iter().copied().find(|pid| waiting.contains_key(pid));
        let root = || left.iter().copied().find(|pid| !children.contains(pid));
        let pid = next
            .or_else(root)
            .or_else(|| left.first().copied())
            .unwrap_or_default();
        left.remove(&pid);
        let orphan = Process {
            cwd: first.then(|| project.to_path_buf()),
            program: "?".into(),
            launched: false,
            confined: false,
        };
        first = false;
        let mut process = waiting.remove(&pid).unwrap_or(orphan);
        for line in files[&pid].lines() {
            if let Some(born) = child(line) {
                waiting.insert(born, process.clone());
            } else if let Some(call) = Call::parse(line) {
                step(&call, &mut process, own, &mut trace);
            }
        }
    }
    trace
}

/// The pid created by this line, in the numbering of the log files.
fn child(line: &str) -> Option<u32> {
    let name = line.split('(').next()?;
    if !["clone", "clone3", "fork", "vfork"].contains(&name) {
        return None;
    }
    let result = line.rsplit_once(" = ")?.1;
    let outer = result
        .split_once("/* ")
        .and_then(|(_, note)| note.split(' ').next());
    outer.unwrap_or(result).trim().parse().ok()
}

fn step(call: &Call, process: &mut Process, own: Option<&Path>, trace: &mut Trace) {
    let ok = !call.result.starts_with('-') && !call.result.starts_with('?');
    let missing = call.result.contains("ENOENT") || call.result.contains("ENOTDIR");
    match call.name {
        "connect" => return connect(call, ok, process, trace),
        "io_uring_setup" => {
            if ok {
                trace.blind.insert(format!(
                    "{} uses io_uring, which strace cannot follow",
                    process.program
                ));
            }
            return;
        }
        "getcwd" => {
            if let Some(Arg::Text(path)) = call.args.first() {
                process.cwd = Some(path.into());
            }
            return;
        }
        "fchdir" => {
            if let (true, Some(Arg::Fd(Some(path)))) = (ok, call.args.first()) {
                process.cwd = Some(path.into());
            }
            return;
        }
        "getdents64" => {
            if let Some(Arg::Fd(Some(path))) = call.args.first() {
                note(Path::new(path), Act::Lists, false, process, trace);
            }
            return;
        }
        "mmap" => {
            let file = call.args.iter().find_map(|a| match a {
                Arg::Fd(Some(path)) => Some(path),
                _ => None,
            });
            if let (true, true, Some(path)) = (ok, call.raw.contains("PROT_EXEC"), file) {
                note(Path::new(path), Act::Runs, false, process, trace);
            }
            return;
        }
        _ => {}
    }
    for path in call.paths(process.cwd.as_deref()) {
        let Some(path) = path else {
            trace.blind.insert(format!(
                "a relative path of {} could not be resolved",
                process.program
            ));
            continue;
        };
        let raw = call.raw;
        let changes = [
            "rename", "link", "symlink", "unlink", "mkdir", "rmdir", "mknod", "truncate", "chmod",
            "chown", "utime",
        ];
        let creates =
            raw.contains("O_WRONLY") || raw.contains("O_CREAT") || raw.contains("O_TRUNC");
        let opens = call.name.starts_with("open") || call.name == "creat";
        let change =
            !call.name.starts_with("readlink") && changes.iter().any(|c| call.name.contains(c));
        let act = if change || (opens && creates) {
            if !ok {
                continue;
            }
            Act::Writes
        } else if missing {
            Act::LooksFor
        } else if !ok {
            continue;
        } else if call.name.starts_with("execve") {
            Act::Runs
        } else if opens && raw.contains("O_DIRECTORY") {
            Act::Lists
        } else if opens && !raw.contains("O_PATH") {
            Act::Reads
        } else {
            Act::Checks
        };
        let follow = !raw.contains("NOFOLLOW")
            && !change
            && !["lstat", "readlink"]
                .iter()
                .any(|n| call.name.starts_with(n));
        if opens && ok && raw.contains("O_RDWR") {
            note(&path, Act::Reads, follow, process, trace);
        }
        note(&path, act, follow, process, trace);
        if let (true, Arg::Fd(Some(real))) = (ok, argument(call.result)) {
            note(Path::new(&real), act, false, process, trace);
        }
        if call.name == "chdir" && ok {
            process.cwd = Some(resolve(&path, true, &mut Vec::new()));
        } else if call.name.starts_with("execve") && ok {
            let ours = own.is_some_and(|own| fs::canonicalize(&path).is_ok_and(|p| p == own));
            if ours {
                // The second word of its command line says what it was asked to do.
                let asked = call.words.get(1).map_or("", String::as_str);
                process.launched = asked == "run" || asked == "run-policy";
            } else if process.launched && path.ends_with("bwrap") {
                // What bwrap itself opens is setup; its child runs behind the wall.
                process.confined = true;
            }
            process.program = path
                .file_name()
                .map_or("?".into(), |n| n.to_string_lossy().into());
        }
    }
}

fn connect(call: &Call, ok: bool, process: &Process, trace: &mut Trace) {
    if process.confined || !(ok || call.result.contains("EINPROGRESS")) {
        return;
    }
    let field = |name: &str| Some(call.raw.split_once(name)?.1.split_once('"')?.0);
    if let Some(path) = field("sun_path=\"") {
        trace.sockets.insert(path.to_string());
    } else if call.raw.contains("AF_INET") {
        let address = field("inet_addr(\"").or(field("inet_pton(AF_INET6, \""));
        let local = address.is_some_and(|a| a.starts_with("127.") || a == "::1");
        trace.network |= !local && !call.raw.contains("htons(0)");
    }
}

fn note(path: &Path, act: Act, follow: bool, process: &Process, trace: &mut Trace) {
    // Our own launcher walks the tree to check it, and bwrap mounts it: not readers.
    if process.launched && (!process.confined || process.program == "bwrap") {
        return;
    }
    let mut links = Vec::new();
    let real = resolve(path, follow, &mut links);
    let act = if act == Act::Reads && code_for(&process.program, &real) {
        Act::LikelyRuns
    } else {
        act
    };
    // Whoever can redirect a link chooses what is read through it.
    let links = links.into_iter().map(|link| (link, Act::Checks));
    for (path, act) in links.chain([(real, act)]) {
        trace.seen.insert(Seen {
            path: path.to_string_lossy().into_owned(),
            act,
            program: process.program.clone(),
            confined: process.confined,
        });
    }
}

/// Resolves links and `..` as the kernel does, even when the end is missing. Done after
/// the run: a link changed in between is resolved to its new target, but an opened file
/// is also recorded under the name the kernel gave it at the time.
fn resolve(path: &Path, follow: bool, links: &mut Vec<PathBuf>) -> PathBuf {
    let mut real = PathBuf::new();
    let parts: Vec<Component> = path.components().collect();
    for (i, part) in parts.iter().enumerate() {
        match part {
            Component::ParentDir => drop(real.pop()),
            Component::CurDir => {}
            other => real.push(other),
        }
        let last = i + 1 == parts.len();
        let target = matches!(part, Component::Normal(_)) && (follow || !last);
        if let (true, Ok(target)) = (target && links.len() < 40, fs::read_link(&real)) {
            links.push(real.clone());
            real.pop();
            real = resolve(&real.join(target), true, links);
        }
    }
    real
}

/// Does this program usually execute, or build something to execute from, such a file?
fn code_for(program: &str, path: &Path) -> bool {
    let name = path.file_name().map_or("", |n| n.to_str().unwrap_or(""));
    let extension = path.extension().map_or("", |e| e.to_str().unwrap_or(""));
    let is = |list: &[&str]| list.iter().any(|p| program.starts_with(p));
    let ends = |list: &[&str]| list.contains(&extension);
    (is(&["python", "pypy", "pytest"]) && ends(&["py", "pyc", "pth"]))
        || (is(&["sh", "bash", "dash", "zsh", "busybox"]) && ends(&["sh", "bash", "env"]))
        || (program == name && ends(&["sh", "bash", "py", "rb", "pl", "js"]))
        || (is(&["make", "gmake", "ninja", "cmake", "ctest"])
            && (name.ends_with("akefile")
                || ends(&["mk", "cmake", "ninja"])
                || name == "CMakeLists.txt"))
        || (is(&["node", "npm", "npx", "bun", "deno", "yarn", "pnpm", "tsc"])
            && ends(&["js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx", "json"]))
        || (is(&["cargo", "rustc"]) && (ends(&["rs", "toml"])))
        || (is(&["go", "compile"]) && (ends(&["go", "mod"])))
        || (is(&["cc", "gcc", "clang", "c++", "g++", "cc1", "ld"])
            && ends(&["c", "h", "cc", "cpp", "hpp", "o", "a", "so"]))
        || (is(&["java", "gradle", "mvn", "javac", "kotlinc"])
            && ends(&["java", "kt", "kts", "jar", "class", "gradle", "xml"]))
        || (is(&["ruby", "rake", "bundle"])
            && (ends(&["rb", "gemspec"]) || name == "Rakefile" || name == "Gemfile"))
        || (is(&["perl", "prove"]) && ends(&["pl", "pm", "t"]))
}

#[derive(Debug)]
enum Arg {
    /// `3</path>` or `AT_FDCWD</path>`; no path when strace could not tell.
    Fd(Option<String>),
    Text(String),
    Other,
}

struct Call<'a> {
    name: &'a str,
    args: Vec<Arg>,
    /// The strings of the first bracketed list: the command line of `execve`.
    words: Vec<String>,
    raw: &'a str,
    result: &'a str,
}

impl<'a> Call<'a> {
    fn parse(line: &'a str) -> Option<Call<'a>> {
        let open = line.find('(')?;
        let name = &line[..open];
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        // Commas and brackets inside strings and paths do not count.
        let bytes = line.as_bytes();
        let (mut depth, mut start, mut pieces, mut i) = (0, open + 1, Vec::new(), open + 1);
        let end = loop {
            match *bytes.get(i)? {
                b'"' => i = closing(bytes, i, b'"')?,
                b'<' if bytes[i - 1].is_ascii_alphanumeric() => i = closing(bytes, i, b'>')?,
                b'[' | b'{' | b'(' => depth += 1,
                b')' if depth == 0 => break i,
                b']' | b'}' | b')' => depth -= 1,
                b',' if depth == 0 => {
                    pieces.push(&line[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
            i += 1;
        };
        pieces.push(&line[start..end]);
        let list = pieces.iter().find(|p| p.trim_start().starts_with('['));
        Some(Call {
            name,
            args: pieces.iter().map(|p| argument(p.trim())).collect(),
            words: list.map_or(Vec::new(), |l| strings(l)),
            raw: &line[open + 1..end],
            result: line[end + 1..].trim_start().strip_prefix("= ")?,
        })
    }

    /// The paths this call names, resolved. `None` marks one that cannot be resolved.
    fn paths(&self, cwd: Option<&Path>) -> Vec<Option<PathBuf>> {
        // These return a path in a later argument, or name one without using it.
        let wanted = match self.name {
            n if n.contains("rename")
                || (n.contains("link")
                    && !n.contains("sym")
                    && !n.contains("read")
                    && !n.contains("un")) =>
            {
                2
            }
            _ => 1,
        };
        let skip = usize::from(self.name.starts_with("symlink"));
        let (mut base, mut found) = (None, Vec::new());
        for arg in &self.args {
            match arg {
                Arg::Fd(path) => base = Some(path.clone()),
                Arg::Text(text) => {
                    let base = base.take();
                    if text.is_empty() {
                        continue; // works on the descriptor itself, already counted
                    }
                    let root = match (&base, Path::new(text).is_absolute()) {
                        (_, true) => Some(PathBuf::from("/")),
                        (Some(Some(dir)), _) => Some(PathBuf::from(dir)),
                        (Some(None), _) | (None, _) => cwd.map(Path::to_path_buf),
                    };
                    found.push(root.map(|root| root.join(text)));
                }
                Arg::Other => {}
            }
        }
        found.into_iter().skip(skip).take(wanted).collect()
    }
}

/// Index of the delimiter closing the one at `from`, skipping escapes.
fn closing(bytes: &[u8], from: usize, end: u8) -> Option<usize> {
    let mut i = from + 1;
    while *bytes.get(i)? != end {
        i += if bytes[i] == b'\\' { 2 } else { 1 };
    }
    Some(i)
}

fn argument(text: &str) -> Arg {
    let bytes = text.as_bytes();
    if let Some(b'"') = bytes.first() {
        return closing(bytes, 0, b'"')
            .map_or(Arg::Other, |end| Arg::Text(unescape(&text[1..end])));
    }
    let head = text.split('<').next().unwrap_or("");
    let number = !head.is_empty() && head.bytes().all(|b| b.is_ascii_digit());
    if head != "AT_FDCWD" && !(number && text.contains('<')) {
        return Arg::Other;
    }
    let path = closing(bytes, head.len(), b'>').filter(|_| text.len() > head.len());
    Arg::Fd(
        path.map(|end| unescape(&text[head.len() + 1..end]))
            .filter(|p| p.starts_with('/')),
    )
}

fn strings(list: &str) -> Vec<String> {
    let (bytes, mut found, mut i) = (list.as_bytes(), Vec::new(), 0);
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let Some(end) = closing(bytes, i, b'"') else {
                break;
            };
            found.push(unescape(&list[i + 1..end]));
            i = end;
        }
        i += 1;
    }
    found
}

/// Undoes the C escapes of strace, octal and hexadecimal included.
fn unescape(text: &str) -> String {
    let (bytes, mut out, mut i) = (text.as_bytes(), Vec::new(), 0);
    while i < bytes.len() {
        if bytes[i] != b'\\' || i + 1 == bytes.len() {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        i += 1;
        let (radix, from, most) = match bytes[i] {
            b'0'..=b'7' => (8, i, 3),
            b'x' => (16, i + 1, 2),
            c => {
                out.push(match c {
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'r' => b'\r',
                    b'v' => 11,
                    b'f' => 12,
                    c => c,
                });
                i += 1;
                continue;
            }
        };
        let digits = bytes[from..]
            .iter()
            .take(most)
            .take_while(|b| (**b as char).is_digit(radix))
            .count();
        out.push(u8::from_str_radix(&text[from..from + digits], radix).unwrap_or(b'?'));
        i = from + digits;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(files: &[(u32, &str)]) -> Trace {
        let files = files
            .iter()
            .map(|(pid, text)| (*pid, text.to_string()))
            .collect();
        interpret(&files, Path::new("/p"), None)
    }

    fn has(trace: &Trace, act: Act, path: &str, program: &str) -> bool {
        trace
            .seen
            .iter()
            .any(|s| s.act == act && s.path == path && s.program == program)
    }

    #[test]
    fn each_kind_of_access_is_recognised() {
        let t = read(&[(
            1,
            r#"execve("/usr/bin/make", ["make", "test"], 0x7f /* 9 vars */) = 0
openat(AT_FDCWD</p>, "GNUmakefile", O_RDONLY) = -1 ENOENT (No such file or directory)
openat(AT_FDCWD</p>, "Makefile", O_RDONLY) = 3</p/Makefile>
getdents64(3</p/src>, 0x55 /* 4 entries */, 32768) = 112
openat(AT_FDCWD</p>, "out/log", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 4</p/out/log>
stat("src/a b,c)\".txt", {st_mode=S_IFREG|0644, st_size=4, ...}) = 0
newfstatat(3</p/src>, "", {st_mode=S_IFDIR}, AT_EMPTY_PATH) = 0
readlink("/p/link", "/etc/passwd", 4095) = 11
mmap(NULL, 99, PROT_READ|PROT_EXEC, MAP_PRIVATE, 3</p/plugin.so>, 0) = 0x7f
openat(AT_FDCWD</p>, "caf\303\251", O_RDONLY) = 5</p/caf\303\251>"#,
        )]);
        assert!(has(&t, Act::LooksFor, "/p/GNUmakefile", "make"));
        assert!(has(&t, Act::LikelyRuns, "/p/Makefile", "make"));
        assert!(has(&t, Act::Lists, "/p/src", "make"));
        assert!(has(&t, Act::Writes, "/p/out/log", "make"));
        assert!(has(&t, Act::Checks, "/p/src/a b,c)\".txt", "make"));
        assert!(has(&t, Act::Checks, "/p/link", "make"));
        assert!(has(&t, Act::Runs, "/p/plugin.so", "make"));
        assert!(has(&t, Act::Reads, "/p/café", "make"));
        assert!(
            !t.seen.iter().any(|s| s.path == "/etc/passwd"),
            "readlink returns this"
        );
        assert!(t.blind.is_empty(), "{:?}", t.blind);
    }

    #[test]
    fn children_inherit_the_directory_and_the_program() {
        let t = read(&[
            (7, "execve(\"/bin/sh\", [\"sh\"], 0x7f /* 9 vars */) = 0\nchdir(\"src\") = 0\nvfork()        = 2 /* 8 in strace's PID NS */"),
            (8, "access(\"a.txt\", R_OK) = 0\nexecve(\"../run.sh\", [\"run.sh\"], 0x7f /* 9 vars */) = 0"),
        ]);
        assert!(has(&t, Act::Checks, "/p/src/a.txt", "sh"));
        assert!(has(&t, Act::Runs, "/p/run.sh", "sh"));
    }

    #[test]
    fn what_is_not_seen_is_said() {
        let t = read(&[
            (1, "execve(\"/usr/bin/docker\", [\"docker\"], 0x7f /* 9 vars */) = 0\nconnect(3<UNIX-STREAM:[9]>, {sa_family=AF_UNIX, sun_path=\"/var/run/docker.sock\"}, 23) = 0\nio_uring_setup(8, {flags=0}) = 4\nconnect(5<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr(\"93.184.216.34\")}, 16) = -1 EINPROGRESS (Operation now in progress)"),
            (5, "stat(\"relative\", {st_mode=S_IFREG}) = 0"),
            (9, "connect(5<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr(\"127.0.0.1\")}, 16) = 0"),
        ]);
        assert!(t.sockets.contains("/var/run/docker.sock") && t.network);
        assert_eq!(t.blind.len(), 2, "{:?}", t.blind);
    }

    #[test]
    fn nonsense_lines_are_ignored() {
        read(&[(
            1,
            "\n)(\n\"\nopenat(\nopenat(AT_FDCWD</p>, \"x\n+++ exited with 0 +++\nstat(\"\\",
        )]);
    }
}
