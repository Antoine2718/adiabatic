//! The `.adia` policy language: a declarative description of a sandbox and of whoever
//! reads, later, what the sandboxed program wrote.
//!
//! It has no loops, variables or expressions, so every question asked of a policy is a
//! finite computation. One rule governs its design: **every word is enforced or
//! rejected**. A construct this version cannot enforce is a parse error, never a note.
//!
//! ```text
//! policy     = "policy" string "{" item* "}" ;
//! item       = "filesystem" "{" ( ("read_only" | "write" | "deny") strings )* "}"
//!            | "network" ("none" | "full") | "ipc" ("none" | "host")
//!            | "env" ident string
//!            | "limits" "{" ( ("max_cpu_seconds" | "max_memory_bytes") number )* "}"
//!            | "domains" "{" domain* "}" | "readers" "{" reader* "}"
//!            | "unread" strings
//!            | "channels" "{" ( "channel" ident "to" ident "bits" number )* "}"
//!            | "assert" assertion ;
//! domain     = "domain" ident "{" [ "authority" ":" authority ] [ "writes" strings ] "}" ;
//! authority  = "inert" | "read_data" | "run_code" | "unbounded" ;
//! reader     = "reader" ident "in" ident ("reads" | "reads_all") strings
//!              "interprets" ("inert" | "executable") [ "declassify" ] ;
//! assertion  = "no_escape" "(" "write" ")" | "read_only" "(" string ")"
//!            | "no_amplification" "(" "agent" ")" ;
//! strings    = string { "," string } ;
//! ```
//!
//! The most specific filesystem rule decides, whatever the order of the lines.

use crate::capacity::Channel;
use crate::readers::{Authority, Domain, Interpret, Reader};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Mode {
    Deny,
    ReadOnly,
    Write,
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub mode: Mode,
    pub path: String,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Assertion {
    NoEscape,
    ReadOnly(String),
    NoAmplification,
}

#[derive(Clone, Default, Debug)]
pub struct Policy {
    pub name: String,
    pub rules: Vec<Rule>,
    pub network: bool,
    pub host_ipc: bool,
    pub env: Vec<(String, String)>,
    pub max_cpu_seconds: Option<u64>,
    pub max_memory_bytes: Option<u64>,
    pub domains: Vec<Domain>,
    pub readers: Vec<Reader>,
    /// Trees the author claims nobody reads. `observe` can refute the claim.
    pub unread: Vec<String>,
    pub channels: Vec<Channel>,
    pub asserts: Vec<Assertion>,
}

// ---------------------------------------------------------------------------- lexer

#[derive(Clone, PartialEq, Eq, Debug)]
enum Token {
    Word(String),
    Str(String),
    Num(u64),
    Sign(char),
}

impl Token {
    fn show(&self) -> String {
        match self {
            Token::Word(w) => format!("`{w}`"),
            Token::Str(s) => format!("\"{s}\""),
            Token::Num(n) => n.to_string(),
            Token::Sign(c) => format!("`{c}`"),
        }
    }
}

fn lex(source: &str) -> Result<Vec<(Token, usize)>, String> {
    let mut tokens = Vec::new();
    for (index, text) in source.lines().enumerate() {
        let line = index + 1;
        let mut rest = text;
        loop {
            rest = rest.trim_start();
            let Some(first) = rest.chars().next() else {
                break;
            };
            if rest.starts_with("//") {
                break;
            }
            let token = if first == '"' {
                let end = rest[1..]
                    .find('"')
                    .ok_or(format!("line {line}: a string is not closed"))?;
                let text = rest[1..=end].to_string();
                rest = &rest[end + 2..];
                Token::Str(text)
            } else if first.is_ascii_alphanumeric() || first == '_' {
                let end = rest
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(rest.len());
                let word = &rest[..end];
                rest = &rest[end..];
                if first.is_ascii_digit() {
                    Token::Num(number(word).map_err(|e| format!("line {line}: {e}"))?)
                } else {
                    Token::Word(word.to_string())
                }
            } else if "{}(),:".contains(first) {
                rest = &rest[1..];
                Token::Sign(first)
            } else {
                return Err(format!("line {line}: unexpected character `{first}`"));
            };
            tokens.push((token, line));
        }
    }
    Ok(tokens)
}

fn number(word: &str) -> Result<u64, String> {
    let split = word
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(word.len());
    let scale = match &word[split..] {
        "" => 1,
        "KB" => 1 << 10,
        "MB" => 1 << 20,
        "GB" => 1 << 30,
        unit => return Err(format!("unknown unit `{unit}` (use KB, MB or GB)")),
    };
    let value: u64 = word[..split].parse().map_err(|_| "number too large")?;
    value.checked_mul(scale).ok_or("number too large".into())
}

// --------------------------------------------------------------------------- parser

struct Parser {
    tokens: Vec<(Token, usize)>,
    at: usize,
}

impl Parser {
    /// Prefixes a message with the line of the token just read.
    fn here(&self, message: String) -> String {
        let last = self.tokens.len().saturating_sub(1);
        let line = self.tokens.get(self.at.saturating_sub(1).min(last));
        format!("line {}: {message}", line.map_or(1, |t| t.1))
    }

    fn next(&mut self) -> Result<Token, String> {
        self.at += 1;
        match self.tokens.get(self.at - 1) {
            Some((token, _)) => Ok(token.clone()),
            None => Err(self.here("the policy ends too early: is a `}` missing?".into())),
        }
    }

    fn accept(&mut self, token: &Token) -> bool {
        let found = self.tokens.get(self.at).is_some_and(|t| t.0 == *token);
        self.at += usize::from(found);
        found
    }

    fn accept_word(&mut self, word: &str) -> bool {
        self.accept(&Token::Word(word.into()))
    }

    fn sign(&mut self, sign: char) -> Result<(), String> {
        match self.next()? {
            Token::Sign(c) if c == sign => Ok(()),
            other => Err(self.here(format!("expected `{sign}`, found {}", other.show()))),
        }
    }

    fn word(&mut self, what: &str) -> Result<String, String> {
        match self.next()? {
            Token::Word(w) => Ok(w),
            other => Err(self.here(format!("expected {what}, found {}", other.show()))),
        }
    }

    fn keyword(&mut self, word: &str) -> Result<(), String> {
        let found = self.word(&format!("`{word}`"))?;
        if found == word {
            return Ok(());
        }
        Err(self.here(format!("expected `{word}`, found `{found}`")))
    }

    fn string(&mut self) -> Result<String, String> {
        match self.next()? {
            Token::Str(s) => Ok(s),
            other => Err(self.here(format!("expected a \"string\", found {}", other.show()))),
        }
    }

    fn strings(&mut self) -> Result<Vec<String>, String> {
        let mut list = vec![self.string()?];
        while self.accept(&Token::Sign(',')) {
            list.push(self.string()?);
        }
        Ok(list)
    }

    fn paths(&mut self) -> Result<Vec<String>, String> {
        let list = self.strings()?;
        match list
            .iter()
            .find(|p| p.is_empty() || p.split('/').any(|c| c == ".."))
        {
            Some(bad) => Err(self.here(format!("\"{bad}\": `..` and empty paths are not allowed"))),
            None => Ok(list),
        }
    }

    fn num(&mut self) -> Result<u64, String> {
        match self.next()? {
            Token::Num(n) => Ok(n),
            other => Err(self.here(format!("expected a number, found {}", other.show()))),
        }
    }

    fn choice(&mut self, what: &str, options: &[&str]) -> Result<String, String> {
        let word = self.word(what)?;
        if options.contains(&word.as_str()) {
            return Ok(word);
        }
        Err(self.here(format!(
            "{what}: expected {}, found `{word}`",
            options.join(" or ")
        )))
    }

    fn block(
        &mut self,
        mut item: impl FnMut(&mut Parser) -> Result<(), String>,
    ) -> Result<(), String> {
        self.sign('{')?;
        while !self.accept(&Token::Sign('}')) {
            item(self)?;
        }
        Ok(())
    }

    fn policy(&mut self) -> Result<Policy, String> {
        self.keyword("policy")?;
        let mut policy = Policy {
            name: self.string()?,
            ..Policy::default()
        };
        self.block(|p| p.item(&mut policy))?;
        if let Some((token, line)) = self.tokens.get(self.at) {
            return Err(format!(
                "line {line}: unexpected {} after the policy",
                token.show()
            ));
        }
        Ok(policy)
    }

    fn item(&mut self, policy: &mut Policy) -> Result<(), String> {
        let section = self.word("a section")?;
        match section.as_str() {
            "filesystem" => self.block(|p| p.rule(policy))?,
            "network" => match self.word("`none` or `full`")?.as_str() {
                "none" => policy.network = false,
                "full" => policy.network = true,
                "loopback" => {
                    return Err(
                        self.here("bwrap cannot give loopback only: use `none` or `full`".into())
                    )
                }
                w => return Err(self.here(format!("network: expected none or full, found `{w}`"))),
            },
            "ipc" => policy.host_ipc = self.choice("ipc", &["none", "host"])? == "host",
            "env" => {
                let name = self.word("a variable name")?;
                let value = self.string()?;
                policy.env.push((name, value));
            }
            "limits" => self.block(|p| p.limit(policy))?,
            "domains" => self.block(|p| p.domain(policy))?,
            "readers" => self.block(|p| p.reader(policy))?,
            "unread" => policy.unread.extend(self.paths()?),
            "channels" => self.block(|p| {
                p.keyword("channel")?;
                let from = p.word("a name")?;
                p.keyword("to")?;
                let to = p.word("a name")?;
                p.keyword("bits")?;
                let bits = p.num()?;
                policy.channels.push(Channel { from, to, bits });
                Ok(())
            })?,
            "assert" => {
                let assertion = self.assertion()?;
                policy.asserts.push(assertion);
            }
            w => return Err(self.here(format!("unknown section `{w}`"))),
        }
        Ok(())
    }

    fn rule(&mut self, policy: &mut Policy) -> Result<(), String> {
        let mode = match self.word("read_only, write or deny")?.as_str() {
            "read_only" => Mode::ReadOnly,
            "write" => Mode::Write,
            "deny" => Mode::Deny,
            "cow_write" => {
                return Err(self.here(
                    "`cow_write` would promise copy-on-write, which is not built: writes reach \
                     your real files at once. Say `write`"
                        .into(),
                ))
            }
            w => return Err(self.here(format!("expected read_only, write or deny, found `{w}`"))),
        };
        for path in self.paths()? {
            let glob = path.contains('*');
            let supported = path.strip_prefix("**/").is_some_and(|n| !n.contains('/'));
            if glob && (mode != Mode::Deny || !supported) {
                return Err(self.here(format!(
                    "\"{path}\": only `deny` takes a pattern, of the form \"**/NAME\""
                )));
            }
            policy.rules.push(Rule { mode, path });
        }
        Ok(())
    }

    fn limit(&mut self, policy: &mut Policy) -> Result<(), String> {
        let key = self.word("a limit")?;
        match key.as_str() {
            "max_cpu_seconds" => policy.max_cpu_seconds = Some(self.num()?),
            "max_memory_bytes" => policy.max_memory_bytes = Some(self.num()?),
            "max_pids" | "max_output_bytes" => {
                return Err(self.here(format!("`{key}` is not enforced yet, so it is refused")))
            }
            w => return Err(self.here(format!("unknown limit `{w}`"))),
        }
        Ok(())
    }

    fn domain(&mut self, policy: &mut Policy) -> Result<(), String> {
        self.keyword("domain")?;
        let name = self.word("a name")?;
        let (mut authority, mut writes) = (Authority::Inert, Vec::new());
        self.sign('{')?;
        if self.accept_word("authority") {
            self.sign(':')?;
            let word = self.choice(
                "authority",
                &["inert", "read_data", "run_code", "unbounded"],
            )?;
            authority = Authority::parse(&word).unwrap_or(Authority::Unbounded);
        }
        if self.accept_word("writes") {
            writes = self.paths()?;
        }
        self.sign('}')?;
        if policy.domains.iter().any(|d| d.name == name) {
            return Err(self.here(format!("domain `{name}` is declared twice")));
        }
        policy.domains.push(Domain {
            name,
            authority,
            writes,
        });
        Ok(())
    }

    fn reader(&mut self, policy: &mut Policy) -> Result<(), String> {
        self.keyword("reader")?;
        let name = self.word("a name")?;
        self.keyword("in")?;
        let domain = self.word("a domain")?;
        let all = self.choice("reader", &["reads", "reads_all"])? == "reads_all";
        let guards = self.paths()?;
        self.keyword("interprets")?;
        let interprets = match self
            .choice("interprets", &["inert", "executable"])?
            .as_str()
        {
            "inert" => Interpret::Inert,
            _ => Interpret::Executable,
        };
        let declassifies = self.accept_word("declassify");
        if policy.readers.iter().any(|r| r.name == name) {
            return Err(self.here(format!("reader `{name}` is declared twice")));
        }
        policy.readers.push(Reader {
            name,
            domain,
            guards,
            all,
            interprets,
            declassifies,
        });
        Ok(())
    }

    fn assertion(&mut self) -> Result<Assertion, String> {
        let name = self.word("an assertion")?;
        self.sign('(')?;
        let argument = self.next()?;
        self.sign(')')?;
        match (name.as_str(), &argument) {
            ("no_escape", Token::Word(w)) if w == "write" => Ok(Assertion::NoEscape),
            ("read_only", Token::Str(p)) => Ok(Assertion::ReadOnly(p.clone())),
            ("no_amplification", Token::Word(w)) if w == "agent" => Ok(Assertion::NoAmplification),
            _ => Err(self.here(format!(
                "`{name}({})` is not an assertion. Known: no_escape(write), read_only(\"path\"), \
                 no_amplification(agent)",
                argument.show()
            ))),
        }
    }
}

pub fn parse(source: &str) -> Result<Policy, String> {
    let mut parser = Parser {
        tokens: lex(source)?,
        at: 0,
    };
    let policy = parser.policy()?;
    for reader in &policy.readers {
        if !policy.domains.iter().any(|d| d.name == reader.domain) {
            return Err(format!(
                "reader `{}` is in domain `{}`, which is not declared",
                reader.name, reader.domain
            ));
        }
    }
    Ok(policy)
}

// ---------------------------------------------------------------------------- paths

/// `./x`, `x` and `.` are relative to the project, `~/x` to HOME.
pub fn expand(path: &str, project: &Path) -> String {
    let full = match (path, path.strip_prefix("~/")) {
        ("~", _) => env::var("HOME").unwrap_or_else(|_| "~".into()).into(),
        (_, Some(rest)) => Path::new(&env::var("HOME").unwrap_or_else(|_| "~".into())).join(rest),
        _ => project.join(path),
    };
    // Rebuilding from components removes `.`, `//` and a trailing slash.
    full.components()
        .collect::<PathBuf>()
        .to_string_lossy()
        .into_owned()
}

/// The way back, for messages and for printed policies.
pub fn shorten(path: &str, project: &Path) -> String {
    if let Ok(rest) = Path::new(path).strip_prefix(project) {
        return format!("./{}", rest.display());
    }
    let home = env::var("HOME").unwrap_or_default();
    match Path::new(path).strip_prefix(&home) {
        Ok(rest) if !home.is_empty() => format!("~/{}", rest.display()),
        _ => path.to_string(),
    }
}

pub fn under(path: &str, root: &str) -> bool {
    Path::new(path).starts_with(root)
}

fn depth(path: &str) -> usize {
    Path::new(path).components().count()
}

/// The rules with absolute paths, most general first. Two modes for one path conflict.
fn resolved(policy: &Policy, project: &Path) -> Result<Vec<(String, Mode)>, String> {
    let mut map = BTreeMap::new();
    for rule in policy.rules.iter().filter(|r| !r.path.contains('*')) {
        let previous = map.insert(expand(&rule.path, project), rule.mode);
        if previous.is_some_and(|mode| mode != rule.mode) {
            return Err(format!("\"{}\" has two different rules", rule.path));
        }
    }
    let mut rules: Vec<(String, Mode)> = map.into_iter().collect();
    rules.sort_by_key(|(path, _)| depth(path));
    Ok(rules)
}

fn mode_at(rules: &[(String, Mode)], path: &str) -> Mode {
    let decides = rules.iter().rev().find(|(root, _)| under(path, root));
    decides.map_or(Mode::Deny, |r| r.1)
}

/// What the agent can write, decided by the rules.
pub struct Surface {
    rules: Vec<(String, Mode)>,
    git: String,
}

pub fn surface(policy: &Policy, project: &Path) -> Result<Surface, String> {
    let git = expand("./.git", project);
    Ok(Surface {
        rules: resolved(policy, project)?,
        git,
    })
}

impl Surface {
    pub fn writes(&self, path: &str) -> bool {
        mode_at(&self.rules, path) == Mode::Write && !under(path, &self.git)
    }

    /// Can the agent write something at, under or above this path?
    pub fn touches(&self, path: &str) -> bool {
        let inside = |r: &(String, Mode)| r.1 == Mode::Write && under(&r.0, path);
        self.writes(path) || self.rules.iter().any(inside)
    }
}

// ------------------------------------------------------------------------- compile

const SYSTEM: [&str; 6] = ["/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64"];

pub struct Compiled {
    pub argv: Vec<String>,
    pub writable: Vec<String>,
    /// Read-only trees outside the system directories.
    pub readable: Vec<String>,
    /// Paths hidden on purpose inside a visible tree, and the rules that reopen parts.
    pub denied: Vec<(String, Vec<String>)>,
    pub notes: Vec<String>,
}

/// Compiles to a `bwrap` command line. The compiler is not trusted: `verdict` parses the
/// result back and proves the policy on it.
pub fn compile(policy: &Policy, project: &Path) -> Result<Compiled, String> {
    let rules = resolved(policy, project)?;
    let (mut argv, mut notes) = (vec!["bwrap".to_string()], Vec::new());
    let (mut writable, mut readable, mut denied) = (Vec::new(), Vec::new(), Vec::new());
    let mut push = |parts: &[&str]| argv.extend(parts.iter().map(|s| s.to_string()));

    for dir in SYSTEM {
        match fs::read_link(dir) {
            Ok(target) => push(&["--symlink", &target.to_string_lossy(), dir]),
            Err(_) if Path::new(dir).exists() => push(&["--ro-bind", dir, dir]),
            Err(_) => {}
        }
    }
    push(&["--proc", "/proc", "--ro-bind", "/proc/sys", "/proc/sys"]);
    push(&["--dev", "/dev", "--tmpfs", "/tmp"]);

    let mut masks: Vec<String> = Vec::new();
    for (i, (path, mode)) in rules.iter().enumerate() {
        let short = shorten(path, project);
        let visible = mode_at(&rules[..i], path) != Mode::Deny;
        match mode {
            Mode::Deny if !visible => {} // nothing outside the rules is visible anyway
            Mode::Deny if !Path::new(path).exists() => {
                notes.push(format!("{short} is denied but does not exist now"));
            }
            Mode::Deny => {
                mask(path, &mut push)?;
                let inside = rules[i + 1..].iter().filter(|r| under(&r.0, path));
                denied.push((path.clone(), inside.map(|r| r.0.clone()).collect()));
            }
            _ if !Path::new(path).exists() => {
                return Err(format!(
                    "{short} does not exist: create it or remove its rule"
                ));
            }
            Mode::ReadOnly if SYSTEM.contains(&path.as_str()) => {}
            Mode::ReadOnly => {
                push(&["--ro-bind", path, path]);
                readable.push(path.clone());
            }
            Mode::Write => {
                push(&["--bind", path, path]);
                writable.push(path.clone());
            }
        }
    }
    // Git runs commands named in its own metadata, so the program never writes there.
    let git = project.join(".git").to_string_lossy().into_owned();
    if Path::new(&git).exists() && mode_at(&rules, &git) == Mode::Write {
        push(&["--ro-bind", &git, &git]);
    }
    // Patterns win over every other rule, so their masks come last.
    let patterns: Vec<&str> = policy
        .rules
        .iter()
        .filter_map(|r| r.path.strip_prefix("**/"))
        .collect();
    if !patterns.is_empty() {
        for root in writable
            .iter()
            .chain(&readable)
            .filter(|r| under(r, &project.to_string_lossy()))
        {
            find(Path::new(root), &patterns, &mut masks)
                .map_err(|e| format!("cannot search {}: {e}", shorten(root, project)))?;
        }
        masks.sort();
        masks.dedup();
        for path in &masks {
            if mode_at(&rules, path) != Mode::Deny {
                mask(path, &mut push)?;
                denied.push((path.clone(), Vec::new()));
            }
        }
        notes.push(format!(
            "{} file(s) match a deny pattern and are hidden",
            masks.len()
        ));
    }

    push(&["--unshare-pid", "--unshare-user", "--cap-drop", "ALL"]);
    if !policy.network {
        push(&["--unshare-net"]);
    }
    if !policy.host_ipc {
        push(&["--unshare-ipc"]);
    }
    push(&["--die-with-parent", "--new-session", "--clearenv"]);
    let mut variables = BTreeMap::from([
        ("PATH", "/usr/local/bin:/usr/bin:/bin".to_string()),
        ("HOME", "/tmp".to_string()),
        ("LANG", "C.UTF-8".to_string()),
    ]);
    for (name, value) in &policy.env {
        let pieces = value.split(':').map(|piece| match piece {
            p if p.starts_with("~/") || p.starts_with("./") => expand(p, project),
            p => p.to_string(),
        });
        variables.insert(name, pieces.collect::<Vec<_>>().join(":"));
    }
    for (name, value) in &variables {
        push(&["--setenv", name, value]);
    }
    Ok(Compiled {
        argv,
        writable,
        readable,
        denied,
        notes,
    })
}

/// Hides a path: an empty directory, or a file whose content is gone.
fn mask(path: &str, push: &mut impl FnMut(&[&str])) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if meta.is_dir() {
        push(&["--tmpfs", path]);
    } else if meta.is_file() && meta.nlink() == 1 {
        push(&["--ro-bind", "/dev/null", path]);
    } else {
        return Err(format!(
            "cannot hide {path}: it is a symlink, a special file or has another hard link"
        ));
    }
    Ok(())
}

/// Entries whose name matches a pattern. Does not follow symlinks.
fn find(dir: &Path, patterns: &[&str], found: &mut Vec<String>) -> std::io::Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if patterns.iter().any(|p| matches(p, &name)) {
            found.push(entry.path().to_string_lossy().into_owned());
        } else if entry.file_type()?.is_dir() {
            find(&entry.path(), patterns, found)?;
        }
    }
    Ok(())
}

/// `*` stands for any run of characters.
fn matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((start, rest)) => name.strip_prefix(start).is_some_and(|tail| {
            let mut cuts = tail.char_indices().map(|c| c.0).chain([tail.len()]);
            cuts.any(|i| matches(rest, &tail[i..]))
        }),
    }
}

// ------------------------------------------------------------------------- algebra

/// Everything `new` allows, or stops promising, compared with `base`. Empty means that
/// `new` is at least as strict.
///
/// Access is a function of the most specific rule, so it is compared on the finite set of
/// roots of both policies: the longest root above a path decides the same way in both.
/// What is known about readers must not shrink either: forgetting a reader would make the
/// proof easier without making anything safer.
pub fn widenings(new: &Policy, base: &Policy, project: &Path) -> Result<Vec<String>, String> {
    let (n, b) = (resolved(new, project)?, resolved(base, project)?);
    let show = |mode| match mode {
        Mode::Deny => "hidden",
        Mode::ReadOnly => "read-only",
        Mode::Write => "writable",
    };
    let mut out = Vec::new();
    for root in n.iter().chain(&b).map(|r| &r.0).collect::<BTreeSet<_>>() {
        let (now, before) = (mode_at(&n, root), mode_at(&b, root));
        if now > before {
            let short = shorten(root, project);
            out.push(format!("{short}: {} -> {}", show(before), show(now)));
        }
    }
    let patterns = |p: &Policy| -> BTreeSet<String> {
        let globs = p.rules.iter().filter(|r| r.path.contains('*'));
        globs.map(|r| r.path.clone()).collect()
    };
    for gone in patterns(base).difference(&patterns(new)) {
        out.push(format!("deny \"{gone}\" removed"));
    }
    if new.network && !base.network {
        out.push("network: none -> full".into());
    }
    if new.host_ipc && !base.host_ipc {
        out.push("ipc: none -> host".into());
    }
    for (name, now, before) in [
        ("max_cpu_seconds", new.max_cpu_seconds, base.max_cpu_seconds),
        (
            "max_memory_bytes",
            new.max_memory_bytes,
            base.max_memory_bytes,
        ),
    ] {
        if before.is_some_and(|b| now.map_or(true, |n| n > b)) {
            out.push(format!("limit {name} raised or removed"));
        }
    }
    for reader in &base.readers {
        let same = new.readers.iter().find(|r| r.name == reader.name);
        match same {
            None => out.push(format!("reader {} is no longer declared", reader.name)),
            Some(now) if claims_less(now, new, reader, base, project) => out.push(format!(
                "reader {} is declared weaker than before: check it with `observe`",
                reader.name
            )),
            Some(_) => {}
        }
    }
    let absolute =
        |list: &[String]| -> BTreeSet<String> { list.iter().map(|p| expand(p, project)).collect() };
    for claim in absolute(&new.unread).difference(&absolute(&base.unread)) {
        out.push(format!(
            "new claim: nobody reads {}",
            shorten(claim, project)
        ));
    }
    for gone in base.asserts.iter().filter(|a| !new.asserts.contains(a)) {
        out.push(format!("assert {} removed", show_assert(gone)));
    }
    Ok(out)
}

/// Does `now` claim less influence than `before`, in any respect?
fn claims_less(now: &Reader, new: &Policy, before: &Reader, base: &Policy, project: &Path) -> bool {
    let domain = |p: &Policy, r: &Reader| {
        let found = p.domains.iter().find(|d| d.name == r.domain);
        let paths = |d: &Domain| d.writes.iter().map(|w| expand(w, project)).collect();
        found.map_or((Authority::Inert, Vec::new()), |d| (d.authority, paths(d)))
    };
    let covers =
        |big: &[String], small: &[String]| small.iter().all(|s| big.iter().any(|b| under(s, b)));
    let full =
        |r: &Reader| -> Vec<String> { r.guards.iter().map(|g| expand(g, project)).collect() };
    let ((auth_now, writes_now), (auth, writes)) = (domain(new, now), domain(base, before));
    auth_now < auth
        || !covers(&writes_now, &writes)
        || !covers(&full(now), &full(before))
        || (now.all && !before.all)
        || (now.all && before.all && !covers(&full(before), &full(now)))
        || (now.interprets == Interpret::Inert && before.interprets == Interpret::Executable)
        || (now.declassifies && !before.declassifies)
}

/// The largest policy that both sides allow, with both sets of readers and promises.
pub fn merge(a: &Policy, b: &Policy, project: &Path) -> Result<Policy, String> {
    let (ra, rb) = (resolved(a, project)?, resolved(b, project)?);
    let mut out = Policy {
        name: format!("{} and {}", a.name, b.name),
        network: a.network && b.network,
        host_ipc: a.host_ipc && b.host_ipc,
        ..a.clone()
    };
    let lower = |x: Option<u64>, y: Option<u64>| x.into_iter().chain(y).min();
    out.max_cpu_seconds = lower(a.max_cpu_seconds, b.max_cpu_seconds);
    out.max_memory_bytes = lower(a.max_memory_bytes, b.max_memory_bytes);
    let roots: BTreeSet<&String> = ra.iter().chain(&rb).map(|r| &r.0).collect();
    out.rules = roots
        .into_iter()
        .map(|root| Rule {
            mode: mode_at(&ra, root).min(mode_at(&rb, root)),
            path: shorten(root, project),
        })
        .collect();
    let globs: BTreeSet<&String> = a
        .rules
        .iter()
        .chain(&b.rules)
        .map(|r| &r.path)
        .filter(|p| p.contains('*'))
        .collect();
    out.rules.extend(globs.into_iter().map(|p| Rule {
        mode: Mode::Deny,
        path: p.clone(),
    }));
    for domain in &b.domains {
        match out.domains.iter().find(|d| d.name == domain.name) {
            None => out.domains.push(domain.clone()),
            Some(same) if same == domain => {}
            Some(_) => return Err(format!("domain `{}` differs: rename one", domain.name)),
        }
    }
    for reader in &b.readers {
        match out.readers.iter().find(|r| r.name == reader.name) {
            None => out.readers.push(reader.clone()),
            Some(same) if same == reader => {}
            Some(_) => return Err(format!("reader `{}` differs: rename one", reader.name)),
        }
    }
    for (name, value) in &b.env {
        match out.env.iter().find(|e| e.0 == *name) {
            None => out.env.push((name.clone(), value.clone())),
            Some(same) if same.1 == *value => {}
            Some(_) => return Err(format!("env {name} differs")),
        }
    }
    // "Nobody reads this" holds for the merge only if both sides claim it.
    let claimed: BTreeSet<String> = b.unread.iter().map(|p| expand(p, project)).collect();
    out.unread.retain(|p| claimed.contains(&expand(p, project)));
    out.channels.extend(b.channels.iter().cloned());
    out.asserts.extend(b.asserts.iter().cloned());
    out.asserts.sort();
    out.asserts.dedup();
    Ok(out)
}

fn show_assert(assertion: &Assertion) -> String {
    match assertion {
        Assertion::NoEscape => "no_escape(write)".into(),
        Assertion::ReadOnly(p) => format!("read_only(\"{p}\")"),
        Assertion::NoAmplification => "no_amplification(agent)".into(),
    }
}

/// Prints a policy that parses back to the same one.
pub fn print(policy: &Policy) -> String {
    let quote = |list: &[String]| {
        let quoted: Vec<String> = list.iter().map(|p| format!("\"{p}\"")).collect();
        quoted.join(", ")
    };
    let mut out = format!("policy \"{}\" {{\n  filesystem {{\n", policy.name);
    for rule in &policy.rules {
        let mode = match rule.mode {
            Mode::Deny => "deny     ",
            Mode::ReadOnly => "read_only",
            Mode::Write => "write    ",
        };
        let _ = writeln!(out, "    {mode} \"{}\"", rule.path);
    }
    let _ = writeln!(
        out,
        "  }}\n  network {}",
        if policy.network { "full" } else { "none" }
    );
    let _ = writeln!(
        out,
        "  ipc {}",
        if policy.host_ipc { "host" } else { "none" }
    );
    for (name, value) in &policy.env {
        let _ = writeln!(out, "  env {name} \"{value}\"");
    }
    for (name, limit) in [
        ("max_cpu_seconds", policy.max_cpu_seconds),
        ("max_memory_bytes", policy.max_memory_bytes),
    ] {
        if let Some(value) = limit {
            let _ = writeln!(out, "  limits {{ {name} {value} }}");
        }
    }
    out += "  domains {\n";
    for d in &policy.domains {
        let writes = if d.writes.is_empty() {
            String::new()
        } else {
            format!(" writes {}", quote(&d.writes))
        };
        let _ = writeln!(
            out,
            "    domain {} {{ authority: {}{writes} }}",
            d.name, d.authority
        );
    }
    out += "  }\n  readers {\n";
    for r in &policy.readers {
        let _ = writeln!(
            out,
            "    reader {} in {} {} {} interprets {}{}",
            r.name,
            r.domain,
            if r.all { "reads_all" } else { "reads" },
            quote(&r.guards),
            if r.interprets == Interpret::Inert {
                "inert"
            } else {
                "executable"
            },
            if r.declassifies { " declassify" } else { "" },
        );
    }
    out += "  }\n";
    if !policy.unread.is_empty() {
        let _ = writeln!(out, "  unread {}", quote(&policy.unread));
    }
    for c in &policy.channels {
        let _ = writeln!(
            out,
            "  channels {{ channel {} to {} bits {} }}",
            c.from, c.to, c.bits
        );
    }
    for assertion in &policy.asserts {
        let _ = writeln!(out, "  assert {}", show_assert(assertion));
    }
    out + "}\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = r#"
        policy "full" {
          filesystem { read_only "./" write "./src", "./tests" deny "./src/keys", "**/.env" }
          network none
          ipc none
          env PATH "~/bin:/usr/bin"
          limits { max_cpu_seconds 60 max_memory_bytes 2GB }
          domains { domain agent { } domain ci { authority: run_code writes "./out" } }
          readers { reader tests in ci reads "./src", "./tests" interprets executable }
          unread "./tmp"
          channels { channel agent to world bits 8 }
          assert no_escape(write)
          assert read_only("./ci")
          assert no_amplification(agent)
        }"#;

    fn project() -> PathBuf {
        PathBuf::from("/srv/project")
    }

    #[test]
    fn printing_and_parsing_are_inverse() {
        let once = print(&parse(FULL).unwrap());
        assert_eq!(once, print(&parse(&once).unwrap()));
    }

    #[test]
    fn what_cannot_be_enforced_is_refused_with_its_line() {
        for (body, word) in [
            ("filesystem { cow_write \"./src\" }", "cow_write"),
            ("limits { max_output_bytes 1KB }", "max_output_bytes"),
            ("limits { max_pids 9 }", "max_pids"),
            ("network loopback", "loopback"),
            ("filesystem { write \"./*.py\" }", "pattern"),
            ("filesystem { read_only \"../x\" }", "`..`"),
            ("assert never(x)", "never"),
            ("assert no_amplification(ci)", "no_amplification"),
            (
                "readers { reader r in ghost reads \"./a\" interprets inert }",
                "ghost",
            ),
        ] {
            let error = parse(&format!("policy \"p\" {{\n{body}\n}}")).unwrap_err();
            assert!(error.contains(word), "{body}: {error}");
            assert!(error.contains("line 2") || word == "ghost", "{error}");
        }
    }

    #[test]
    fn patterns_match_names() {
        assert!(
            matches(".env*", ".env.local") && matches("*.pem", "a.pem") && matches(".env", ".env")
        );
        assert!(!matches("*.pem", "a.pem.txt") && !matches(".env", "x.env"));
    }

    #[test]
    fn every_removed_protection_is_a_widening() {
        let base = parse(FULL).unwrap();
        assert!(widenings(&base, &base, &project()).unwrap().is_empty());
        for (from, to) in [
            (", \"**/.env\"", ""),
            (", \"./tests\" deny", ", \"./tests\", \"./ci\" deny"),
            ("\"./src/keys\", ", ""),
            ("network none", "network full"),
            ("ipc none", "ipc host"),
            ("max_cpu_seconds 60", ""),
            ("2GB", "3GB"),
            (
                "reader tests in ci reads \"./src\", \"./tests\" interprets executable",
                "",
            ),
            ("reads \"./src\", \"./tests\"", "reads \"./src\""),
            ("reads \"./src\"", "reads_all \"./src\""),
            ("interprets executable", "interprets inert"),
            ("interprets executable", "interprets executable declassify"),
            ("run_code", "read_data"),
            (" writes \"./out\"", ""),
            ("unread \"./tmp\"", "unread \"./tmp\", \"./src\""),
            ("assert read_only(\"./ci\")", ""),
            ("assert no_amplification(agent)", ""),
        ] {
            let changed = FULL.replacen(from, to, 1);
            assert_ne!(changed, FULL, "{from} not found");
            let found = widenings(&parse(&changed).unwrap(), &base, &project()).unwrap();
            assert!(!found.is_empty(), "missed: {from} -> {to}");
        }
    }

    /// The comparison on roots against brute force on a small tree, for random policies.
    #[test]
    fn comparison_and_merge_agree_with_brute_force() {
        let nodes = ["./", "./a", "./a/b", "./a/c", "./d"];
        let probes = ["", "a", "a/b", "a/b/x", "a/c", "a/x", "d", "d/x", "z"];
        let mut seed = 7u64;
        let mut random = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let modes = [Mode::Deny, Mode::ReadOnly, Mode::Write];
        for _ in 0..2000 {
            let mut draw = || Policy {
                rules: nodes
                    .iter()
                    .filter_map(|n| {
                        let r = random() as usize;
                        (r % 2 == 0).then(|| Rule {
                            mode: modes[(r / 2) % 3],
                            path: n.to_string(),
                        })
                    })
                    .collect(),
                ..Policy::default()
            };
            let (a, b) = (draw(), draw());
            let (root, merged) = (project(), merge(&a, &b, &project()).unwrap());
            let at = |p: &Policy, x: &str| {
                let path = expand(&format!("./{x}"), &root);
                mode_at(&resolved(p, &root).unwrap(), &path)
            };
            let wider = probes.iter().any(|x| at(&a, x) > at(&b, x));
            assert_eq!(!widenings(&a, &b, &root).unwrap().is_empty(), wider);
            for x in probes {
                assert_eq!(at(&merged, x), at(&a, x).min(at(&b, x)));
            }
        }
    }
}
