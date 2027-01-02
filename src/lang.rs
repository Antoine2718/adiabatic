//! The `.adia` policy language: a deliberately non-Turing-complete description of a
//! confinement envelope and its downstream readers.
//!
//! Turing completeness would forfeit the decision procedure (Rice): proving what an
//! arbitrary program does is undecidable. So `.adia` has no loops, no variables, no
//! expressions — only declarations. Every question we ask of it (compile, prove,
//! refine, diff) is then a finite computation.
//!
//! Grammar (EBNF):
//!
//! ```text
//! policy      = "policy" string "{" item* "}" ;
//! item        = filesystem | "network" netval | "ipc" ipcval
//!             | limits | domains | readers | "assert" assertion ;
//! filesystem  = "filesystem" "{" fsrule* "}" ;
//! fsrule      = ("read_only" | "cow_write" | "deny") string { "," string } ;
//! netval      = "none" | "loopback" | "full" ;
//! ipcval      = "none" | "host" ;
//! limits      = "limits" "{" ( ("max_output_bytes" | "max_pids") number )* "}" ;
//! domains     = "domains" "{" domain* "}" ;
//! domain      = "domain" ident "{" [ "authority" ":" authval ] "}" ;
//! authval     = "inert" | "read_data" | "run_code" | "unbounded" ;
//! readers     = "readers" "{" reader* "}" ;
//! reader      = "reader" ident "in" ident "reads" string "interprets" ("inert"|"executable") ;
//! assertion   = ident "(" [ string | ident | number ] ")" ;
//! ```

use crate::readers::{Authority, Domain, Interpret, Reader};
use std::collections::BTreeSet;
use std::env;
use std::fmt::Write as _;
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Net {
    None,
    Loopback,
    Full,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ipc {
    None,
    Host,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    ReadOnly,
    CowWrite,
    Deny,
}

/// One filesystem rule, its path kept exactly as written (resolution happens at compile).
#[derive(Debug)]
pub struct Rule {
    pub mode: Mode,
    pub path: String,
}

#[derive(Debug)]
pub enum Assertion {
    NoEscapeCow,
    ReadOnly(String),
    NoAmplification(String),
    MaxOutputBytes(u64),
}

#[derive(Debug)]
pub struct Policy {
    pub name: String,
    pub rules: Vec<Rule>,
    pub net: Net,
    pub ipc: Ipc,
    pub max_output_bytes: Option<u64>,
    pub max_pids: Option<u64>,
    pub max_cpu_seconds: Option<u64>,
    pub max_memory_bytes: Option<u64>,
    pub domains: Vec<Domain>,
    pub readers: Vec<Reader>,
    pub asserts: Vec<Assertion>,
}

// ---------------------------------------------------------------------------- lexer

#[derive(Clone, PartialEq, Eq, Debug)]
enum Token {
    Ident(String),
    Str(String),
    Num(u64),
    LBrace,
    RBrace,
    LParen,
    RParen,
    Comma,
    Colon,
}

fn lex(source: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let bytes = source.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'{' => (tokens.push(Token::LBrace), i += 1).1,
            b'}' => (tokens.push(Token::RBrace), i += 1).1,
            b'(' => (tokens.push(Token::LParen), i += 1).1,
            b')' => (tokens.push(Token::RParen), i += 1).1,
            b',' => (tokens.push(Token::Comma), i += 1).1,
            b':' => (tokens.push(Token::Colon), i += 1).1,
            b'"' => {
                let start = i + 1;
                i = start;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\n' {
                        return Err("unterminated string".into());
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err("unterminated string".into());
                }
                tokens.push(Token::Str(source[start..i].to_string()));
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let mut value: u64 = source[start..i]
                    .parse()
                    .map_err(|_| "number too large".to_string())?;
                // A size suffix, e.g. 10MB.
                let suffix_start = i;
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                let scale = match &source[suffix_start..i] {
                    "" => 1,
                    "KB" => 1024,
                    "MB" => 1024 * 1024,
                    "GB" => 1024 * 1024 * 1024,
                    other => return Err(format!("unknown size suffix `{other}`")),
                };
                value = value
                    .checked_mul(scale)
                    .ok_or("number too large".to_string())?;
                tokens.push(Token::Num(value));
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                tokens.push(Token::Ident(source[start..i].to_string()));
            }
            other => return Err(format!("unexpected character `{}`", other as char)),
        }
    }
    Ok(tokens)
}

// --------------------------------------------------------------------------- parser

struct Parser {
    tokens: Vec<Token>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn next(&mut self) -> Result<Token, String> {
        let token = self
            .tokens
            .get(self.at)
            .cloned()
            .ok_or("unexpected end of policy")?;
        self.at += 1;
        Ok(token)
    }

    fn expect(&mut self, token: &Token) -> Result<(), String> {
        if self.next()? == *token {
            Ok(())
        } else {
            Err(format!("expected {token:?}"))
        }
    }

    fn ident(&mut self) -> Result<String, String> {
        match self.next()? {
            Token::Ident(name) => Ok(name),
            other => Err(format!("expected a name, found {other:?}")),
        }
    }

    fn string(&mut self) -> Result<String, String> {
        match self.next()? {
            Token::Str(text) => Ok(text),
            other => Err(format!("expected a string, found {other:?}")),
        }
    }

    fn keyword(&mut self, word: &str) -> Result<(), String> {
        match self.next()? {
            Token::Ident(name) if name == word => Ok(()),
            other => Err(format!("expected `{word}`, found {other:?}")),
        }
    }

    fn parse_policy(&mut self) -> Result<Policy, String> {
        self.keyword("policy")?;
        let name = self.string()?;
        self.expect(&Token::LBrace)?;
        let mut policy = Policy {
            name,
            rules: Vec::new(),
            net: Net::None,
            ipc: Ipc::None,
            max_output_bytes: None,
            max_pids: None,
            max_cpu_seconds: None,
            max_memory_bytes: None,
            domains: Vec::new(),
            readers: Vec::new(),
            asserts: Vec::new(),
        };
        while self.peek() != Some(&Token::RBrace) {
            let section = self.ident()?;
            match section.as_str() {
                "filesystem" => self.parse_filesystem(&mut policy)?,
                "network" => policy.net = self.parse_net()?,
                "ipc" => policy.ipc = self.parse_ipc()?,
                "limits" => self.parse_limits(&mut policy)?,
                "domains" => self.parse_domains(&mut policy)?,
                "readers" => self.parse_readers(&mut policy)?,
                "assert" => {
                    let assertion = self.parse_assert()?;
                    policy.asserts.push(assertion);
                }
                other => return Err(format!("unknown section `{other}`")),
            }
        }
        self.expect(&Token::RBrace)?;
        if self.at != self.tokens.len() {
            return Err("trailing tokens after the policy".into());
        }
        Ok(policy)
    }

    fn parse_filesystem(&mut self, policy: &mut Policy) -> Result<(), String> {
        self.expect(&Token::LBrace)?;
        while self.peek() != Some(&Token::RBrace) {
            let mode = match self.ident()?.as_str() {
                "read_only" => Mode::ReadOnly,
                "cow_write" => Mode::CowWrite,
                "deny" => Mode::Deny,
                other => return Err(format!("unknown filesystem rule `{other}`")),
            };
            loop {
                let path = self.string()?;
                policy.rules.push(Rule { mode, path });
                if self.peek() == Some(&Token::Comma) {
                    self.at += 1;
                } else {
                    break;
                }
            }
        }
        self.expect(&Token::RBrace)
    }

    fn parse_net(&mut self) -> Result<Net, String> {
        match self.ident()?.as_str() {
            "none" => Ok(Net::None),
            "loopback" => Ok(Net::Loopback),
            "full" => Ok(Net::Full),
            other => Err(format!(
                "network must be none, loopback or full, found `{other}`"
            )),
        }
    }

    fn parse_ipc(&mut self) -> Result<Ipc, String> {
        match self.ident()?.as_str() {
            "none" => Ok(Ipc::None),
            "host" => Ok(Ipc::Host),
            other => Err(format!("ipc must be none or host, found `{other}`")),
        }
    }

    fn parse_limits(&mut self, policy: &mut Policy) -> Result<(), String> {
        self.expect(&Token::LBrace)?;
        while self.peek() != Some(&Token::RBrace) {
            let key = self.ident()?;
            let value = match self.next()? {
                Token::Num(n) => n,
                other => return Err(format!("expected a number, found {other:?}")),
            };
            match key.as_str() {
                "max_output_bytes" => policy.max_output_bytes = Some(value),
                "max_pids" => policy.max_pids = Some(value),
                "max_cpu_seconds" => policy.max_cpu_seconds = Some(value),
                "max_memory_bytes" => policy.max_memory_bytes = Some(value),
                other => return Err(format!("unknown limit `{other}`")),
            }
        }
        self.expect(&Token::RBrace)
    }

    fn parse_domains(&mut self, policy: &mut Policy) -> Result<(), String> {
        self.expect(&Token::LBrace)?;
        while self.peek() != Some(&Token::RBrace) {
            self.keyword("domain")?;
            let name = self.ident()?;
            self.expect(&Token::LBrace)?;
            let mut authority = Authority::Inert;
            if self.peek() != Some(&Token::RBrace) {
                self.keyword("authority")?;
                self.expect(&Token::Colon)?;
                let word = self.ident()?;
                authority = Authority::parse(&word).ok_or(format!("unknown authority `{word}`"))?;
            }
            self.expect(&Token::RBrace)?;
            policy.domains.push(Domain { name, authority });
        }
        self.expect(&Token::RBrace)
    }

    fn parse_readers(&mut self, policy: &mut Policy) -> Result<(), String> {
        self.expect(&Token::LBrace)?;
        while self.peek() != Some(&Token::RBrace) {
            self.keyword("reader")?;
            let name = self.ident()?;
            self.keyword("in")?;
            let domain = self.ident()?;
            self.keyword("reads")?;
            let reads = self.string()?;
            self.keyword("interprets")?;
            let interprets = match self.ident()?.as_str() {
                "inert" => Interpret::Inert,
                "executable" => Interpret::Executable,
                other => {
                    return Err(format!(
                        "interprets must be inert or executable, found `{other}`"
                    ))
                }
            };
            policy.readers.push(Reader {
                name,
                domain,
                reads,
                interprets,
            });
        }
        self.expect(&Token::RBrace)
    }

    fn parse_assert(&mut self) -> Result<Assertion, String> {
        let name = self.ident()?;
        self.expect(&Token::LParen)?;
        let argument = match self.peek() {
            Some(Token::RParen) => None,
            _ => Some(self.next()?),
        };
        self.expect(&Token::RParen)?;
        match (name.as_str(), argument) {
            ("no_escape", Some(Token::Ident(w))) if w == "cow_write" => Ok(Assertion::NoEscapeCow),
            ("read_only", Some(Token::Str(p))) => Ok(Assertion::ReadOnly(p)),
            ("no_amplification", Some(Token::Ident(d))) => Ok(Assertion::NoAmplification(d)),
            ("max_output_bytes", Some(Token::Num(n))) => Ok(Assertion::MaxOutputBytes(n)),
            (other, _) => Err(format!("unknown or ill-formed assertion `{other}`")),
        }
    }
}

/// Parses and type-checks a policy.
pub fn parse(source: &str) -> Result<Policy, String> {
    let mut parser = Parser {
        tokens: lex(source)?,
        at: 0,
    };
    let policy = parser.parse_policy()?;
    type_check(&policy)?;
    Ok(policy)
}

/// Static checks that do not need the filesystem: references resolve, names are unique.
fn type_check(policy: &Policy) -> Result<(), String> {
    let mut domain_names = BTreeSet::new();
    for domain in &policy.domains {
        if !domain_names.insert(domain.name.as_str()) {
            return Err(format!("domain `{}` declared twice", domain.name));
        }
    }
    for reader in &policy.readers {
        if !domain_names.contains(reader.domain.as_str()) {
            return Err(format!(
                "reader `{}` is in undeclared domain `{}`",
                reader.name, reader.domain
            ));
        }
    }
    for assertion in &policy.asserts {
        if let Assertion::NoAmplification(domain) = assertion {
            if !domain_names.contains(domain.as_str()) {
                return Err(format!(
                    "no_amplification names undeclared domain `{domain}`"
                ));
            }
        }
        if let Assertion::MaxOutputBytes(n) = assertion {
            if policy.max_output_bytes != Some(*n) {
                return Err("assert max_output_bytes(n) must match the limits block".into());
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------- compile

/// A policy compiled to a concrete target. `runtime_denies` are glob rules the mount
/// model cannot express; the launcher enforces them by scanning at start.
pub struct Compiled {
    pub argv: Vec<String>,
    pub writable: Vec<String>,
    pub runtime_denies: Vec<String>,
    pub notes: Vec<String>,
}

/// Expands `./x` against the project and `~/x` against HOME. Globs pass through, so
/// the same routine resolves mount paths and reader paths consistently.
pub fn expand(path: &str, project: &Path) -> String {
    let expanded = if let Some(rest) = path.strip_prefix("~/") {
        match env::var("HOME") {
            Ok(home) => format!("{home}/{rest}"),
            Err(_) => path.to_string(),
        }
    } else if let Some(rest) = path.strip_prefix("./") {
        format!("{}/{rest}", project.display())
    } else if path == "." {
        project.display().to_string()
    } else {
        path.to_string()
    };
    expanded.trim_end_matches('/').to_string()
}

/// Expands a path, rejecting globs (which the mount model cannot express).
fn resolve(path: &str, project: &Path) -> Result<String, String> {
    if path.contains('*') {
        return Err("glob".into());
    }
    Ok(expand(path, project))
}

/// Compiles to a `bwrap` command line for the current project directory. The hardening
/// tail (namespaces, dropped capabilities, sealed kernel settings) is always included;
/// `network full` and `ipc host` only relax what the policy explicitly allows.
const SYSTEM: [&str; 6] = ["/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64"];

pub fn compile(policy: &Policy, project: &Path) -> Result<Compiled, String> {
    if policy.net == Net::Loopback {
        return Err("network loopback is not compilable to bwrap yet".into());
    }
    let mut argv = vec!["bwrap".to_string()];
    let mut push = |parts: &[&str]| argv.extend(parts.iter().map(|s| s.to_string()));
    let mut writable = Vec::new();
    let mut runtime_denies = Vec::new();
    let mut notes = Vec::new();

    // System directories a program needs to start. Symlinks are reproduced, not followed.
    for dir in SYSTEM {
        match std::fs::read_link(dir) {
            Ok(target) => push(&["--symlink", &target.to_string_lossy(), dir]),
            Err(_) if std::path::Path::new(dir).exists() => push(&["--ro-bind", dir, dir]),
            Err(_) => {}
        }
    }
    push(&["--proc", "/proc", "--ro-bind", "/proc/sys", "/proc/sys"]);
    push(&["--dev", "/dev", "--tmpfs", "/tmp"]);

    for rule in &policy.rules {
        match resolve(&rule.path, project) {
            // A read-only rule for a system dir is already in the prelude above.
            Ok(path) if rule.mode == Mode::ReadOnly && SYSTEM.contains(&path.as_str()) => {}
            Ok(path) => match rule.mode {
                Mode::ReadOnly => push(&["--ro-bind", &path, &path]),
                Mode::CowWrite => {
                    push(&["--bind", &path, &path]);
                    writable.push(path);
                }
                Mode::Deny => push(&["--tmpfs", &path]),
            },
            Err(_) if rule.path.contains('*') => {
                if rule.mode == Mode::Deny {
                    runtime_denies.push(rule.path.clone());
                } else {
                    return Err(format!("`{}` uses a glob, only deny may", rule.path));
                }
            }
            Err(e) => return Err(format!("{}: {e}", rule.path)),
        }
    }
    if !runtime_denies.is_empty() {
        notes.push(format!(
            "{} deny glob(s) are enforced at launch, not proved statically",
            runtime_denies.len()
        ));
    }

    let mut tail = vec!["--unshare-pid", "--unshare-user", "--cap-drop", "ALL"];
    match policy.net {
        Net::None => tail.push("--unshare-net"),
        Net::Full => notes.push("network full: the program can reach the network".into()),
        Net::Loopback => unreachable!(),
    }
    match policy.ipc {
        Ipc::None => tail.push("--unshare-ipc"),
        Ipc::Host => notes.push("ipc host: System V IPC is shared with the host".into()),
    }
    tail.extend(["--die-with-parent", "--new-session", "--clearenv"]);
    push(&tail);

    if policy.max_pids.is_some() || policy.max_output_bytes.is_some() {
        notes.push("resource limits are declared but enforced by the runtime, not bwrap".into());
    }
    Ok(Compiled {
        argv,
        writable,
        runtime_denies,
        notes,
    })
}

// ------------------------------------------------------------------------- algebra

/// The set of effects a policy permits, as a comparable summary: writable and readable
/// path prefixes, whether the network and host IPC are reachable, and the greatest
/// authority any reader carries. Refinement is inclusion of this summary.
pub struct Capabilities {
    pub writable: BTreeSet<String>,
    pub readable: BTreeSet<String>,
    pub network: bool,
    pub host_ipc: bool,
    pub top_reader: Authority,
}

pub fn capabilities(policy: &Policy, project: &Path) -> Capabilities {
    let mut writable = BTreeSet::new();
    let mut readable = BTreeSet::new();
    for rule in &policy.rules {
        if let Ok(path) = resolve(&rule.path, project) {
            match rule.mode {
                Mode::CowWrite => {
                    writable.insert(path.clone());
                    readable.insert(path);
                }
                Mode::ReadOnly => {
                    readable.insert(path);
                }
                Mode::Deny => {}
            }
        }
    }
    let top_reader = policy
        .readers
        .iter()
        .filter_map(|r| policy.domains.iter().find(|d| d.name == r.domain))
        .map(|d| d.authority)
        .max()
        .unwrap_or(Authority::Inert);
    Capabilities {
        writable,
        readable,
        network: policy.net != Net::None,
        host_ipc: policy.ipc == Ipc::Host,
        top_reader,
    }
}

/// Covered when every prefix in `small` lies under some prefix in `big`.
fn covered(small: &BTreeSet<String>, big: &BTreeSet<String>) -> bool {
    small.iter().all(|s| {
        big.iter().any(|b| {
            s == b
                || s.strip_prefix(b.as_str())
                    .is_some_and(|r| r.starts_with('/'))
        })
    })
}

/// Does policy `a` grant no more than policy `b`? A preorder: reflexive and transitive.
/// Used to block a pull request that would widen a sandbox without review.
pub fn implies(a: &Capabilities, b: &Capabilities) -> bool {
    covered(&a.writable, &b.writable)
        && covered(&a.readable, &b.readable)
        && (!a.network || b.network)
        && (!a.host_ipc || b.host_ipc)
        && a.top_reader <= b.top_reader
}

/// A human-readable account of what `b` grants that `a` does not, and the reverse.
pub fn diff(a: &Capabilities, b: &Capabilities) -> String {
    let mut out = String::new();
    let line = |out: &mut String, sign: &str, what: &str, set: Vec<&String>| {
        for item in set {
            let _ = writeln!(out, "{sign} {what} {item}");
        }
    };
    line(
        &mut out,
        "-",
        "writable",
        b.writable.difference(&a.writable).collect(),
    );
    line(
        &mut out,
        "+",
        "writable",
        a.writable.difference(&b.writable).collect(),
    );
    line(
        &mut out,
        "-",
        "readable",
        b.readable.difference(&a.readable).collect(),
    );
    line(
        &mut out,
        "+",
        "readable",
        a.readable.difference(&b.readable).collect(),
    );
    if a.network != b.network {
        let _ = writeln!(out, "{} network", if a.network { "+" } else { "-" });
    }
    if a.host_ipc != b.host_ipc {
        let _ = writeln!(out, "{} host_ipc", if a.host_ipc { "+" } else { "-" });
    }
    if a.top_reader != b.top_reader {
        let _ = writeln!(out, "reader authority {} -> {}", b.top_reader, a.top_reader);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const STRICT: &str = r#"
        policy "strict" {
          filesystem {
            read_only "/usr"
            cow_write "./src"
            deny "**/.env"
          }
          network none
          ipc none
          limits { max_output_bytes 10MB }
          domains {
            domain agent { }
            domain ci { authority: run_code }
          }
          readers {
            reader tests in ci reads "./src" interprets executable
          }
          assert no_amplification(agent)
          assert max_output_bytes(10MB)
        }
    "#;

    #[test]
    fn the_flagship_policy_parses() {
        let policy = parse(STRICT).unwrap();
        assert_eq!(policy.name, "strict");
        assert_eq!(policy.max_output_bytes, Some(10 * 1024 * 1024));
        assert_eq!(policy.readers.len(), 1);
    }

    #[test]
    fn a_reader_in_an_undeclared_domain_is_rejected() {
        let source = r#"policy "x" { readers { reader r in ghost reads "./a" interprets inert } }"#;
        assert!(parse(source).unwrap_err().contains("ghost"));
    }

    #[test]
    fn a_mismatched_output_assertion_is_rejected() {
        let source =
            r#"policy "x" { limits { max_output_bytes 1MB } assert max_output_bytes(2MB) }"#;
        assert!(parse(source).is_err());
    }

    #[test]
    fn compilation_emits_hardening_and_a_writable_bind() {
        let policy = parse(STRICT).unwrap();
        let project = std::path::PathBuf::from("/srv/project");
        let compiled = compile(&policy, &project).unwrap();
        let joined = compiled.argv.join(" ");
        assert!(joined.contains("--unshare-net"));
        assert!(joined.contains("--unshare-ipc"));
        assert!(joined.contains("--cap-drop ALL"));
        assert!(joined.contains("--bind /srv/project/src /srv/project/src"));
        assert_eq!(compiled.writable, ["/srv/project/src"]);
        assert_eq!(compiled.runtime_denies, ["**/.env"]);
    }

    #[test]
    fn refinement_is_a_preorder_and_catches_widening() {
        let project = std::path::PathBuf::from("/srv/project");
        let strict = capabilities(&parse(STRICT).unwrap(), &project);
        let loose_src = r#"policy "loose" {
            filesystem { read_only "/usr" cow_write "./" }
            network full ipc none
            domains { domain agent { } domain ci { authority: run_code } }
            readers { reader tests in ci reads "./src" interprets executable }
        }"#;
        let loose = capabilities(&parse(loose_src).unwrap(), &project);
        assert!(implies(&strict, &loose), "strict must refine loose");
        assert!(!implies(&loose, &strict), "loose must not refine strict");
        assert!(implies(&strict, &strict), "reflexive");
    }
}
