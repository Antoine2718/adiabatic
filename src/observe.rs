//! Reader conformance: does a real downstream command behave as the policy declares?
//!
//! One run can refute the reader graph, with a witness. It can never show that nobody
//! else reads: other commands, other machines and people are outside its view.

use crate::attest::{Divergence, Link};
use crate::lang::{self, Policy, Surface};
use crate::readers::{Authority, Interpret, Reader};
use crate::trace::{Act, Seen, Trace};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

pub struct Conformance {
    pub divergences: Vec<Divergence>,
    /// What this run could not settle.
    pub open: Vec<String>,
    /// Accesses to trees the agent can write.
    pub edges: Vec<Seen>,
    /// A corrected declaration, ready to paste.
    pub fix: Option<String>,
}

impl Conformance {
    pub fn verdict(&self) -> (&'static str, u8) {
        match (self.divergences.is_empty(), self.open.is_empty()) {
            (false, _) => ("DIVERGES", 1),
            (true, false) => ("NO_CONCLUSION", 2),
            (true, true) => ("CONFORMS", 0),
        }
    }
}

/// Picks the reader a command stands for: by name, or the only one.
pub fn pick<'a>(policy: &'a Policy, name: Option<&str>) -> Result<&'a Reader, String> {
    let names = || {
        let all: Vec<&str> = policy.readers.iter().map(|r| r.name.as_str()).collect();
        all.join(", ")
    };
    match (name, policy.readers.as_slice()) {
        (Some(name), list) => {
            let found = list.iter().find(|r| r.name == name);
            found.ok_or(format!(
                "no reader `{name}`; the policy declares: {}",
                names()
            ))
        }
        (None, [only]) => Ok(only),
        (None, []) => Err("the policy declares no reader: start with `adiabatic learn`".into()),
        (None, _) => Err(format!(
            "say which reader this is, with --as NAME: {}",
            names()
        )),
    }
}

pub fn compare(
    policy: &Policy,
    reader: &Reader,
    trace: &Trace,
    project: &Path,
) -> Result<Conformance, String> {
    let surface = lang::surface(policy, project)?;
    let guards: Vec<String> = reader
        .guards
        .iter()
        .map(|g| lang::expand(g, project))
        .collect();
    let unread: Vec<String> = policy
        .unread
        .iter()
        .map(|g| lang::expand(g, project))
        .collect();
    let domain = policy.domains.iter().find(|d| d.name == reader.domain);
    let authority = domain.map_or(Authority::Inert, |d| d.authority);
    let short = |path: &str| lang::shorten(path, project);
    let covered = |path: &str| guards.iter().any(|g| lang::under(path, g));
    let edges = influenced(trace, &surface);

    let mut divergences = Vec::new();
    let mut charge = |witness: String| {
        divergences.push(Divergence {
            link: Link::ReaderGraph,
            witness,
            replay: String::new(),
        });
    };
    // 1. Something the agent can write was used, and the declaration does not say so.
    let mut missing = BTreeSet::new();
    for edge in edges.iter().filter(|e| !covered(&e.path)) {
        if !missing.insert(edge.path.clone()) {
            continue;
        }
        let claim = if unread.iter().any(|u| lang::under(&edge.path, u)) {
            "declared `unread`"
        } else {
            "not declared"
        };
        let absent = if edge.act == Act::LooksFor {
            ", which the agent could create"
        } else {
            ""
        };
        charge(format!(
            "{} {} {}{absent}: {claim}",
            edge.program,
            edge.act.label(),
            short(&edge.path)
        ));
    }
    // 2. More power than declared.
    let inside = |e: &&Seen| covered(&e.path);
    let ran = edges.iter().filter(inside).find(|e| e.act == Act::Runs);
    let likely = edges
        .iter()
        .filter(inside)
        .find(|e| e.act == Act::LikelyRuns);
    if let (Some(edge), Interpret::Inert) = (ran, reader.interprets) {
        charge(format!(
            "declared `interprets inert`, but {} was executed by {}",
            short(&edge.path),
            edge.program
        ));
    }
    let free = |act: Act| edges.iter().find(|e| e.act == act && !e.confined);
    if authority < Authority::RunCode {
        if let Some(edge) = free(Act::Runs).or_else(|| free(Act::LikelyRuns)) {
            charge(format!(
                "domain `{}` is declared {authority}, but {} {} {} outside any sandbox, with \
                 your full rights",
                reader.domain,
                edge.program,
                edge.act.label(),
                short(&edge.path)
            ));
        }
    }
    // 3. A two-person rule is only real if the reader consults every guard.
    if reader.all {
        for guard in &guards {
            let consulted = |s: &Seen| s.act != Act::Writes && lang::under(&s.path, guard);
            if !trace.seen.iter().any(consulted) {
                charge(format!(
                    "`reads_all` promises a check of {}, and it was never looked at",
                    short(guard)
                ));
            }
        }
    }

    // 4. What a reader writes carries the influence further, so it must be declared.
    let onward: Vec<String> = domain.map_or(Vec::new(), |d| {
        d.writes.iter().map(|w| lang::expand(w, project)).collect()
    });
    let mut written = outputs(trace, &surface, project);
    written.retain(|path| !onward.iter().any(|w| lang::under(path, w)));
    for place in gather(&written, project) {
        charge(format!(
            "it wrote {place}: declare `writes \"{place}\"` in domain `{}`, so that whoever reads \
             it is counted",
            reader.domain
        ));
    }

    let mut open: Vec<String> = trace.blind.iter().cloned().collect();
    if trace.exit != 0 {
        open.push(format!(
            "the command failed (exit {}), so it may have stopped early",
            trace.exit
        ));
    }
    if edges.is_empty() {
        open.push("the command used nothing the agent can write".into());
    }
    if let (Some(edge), None, Interpret::Inert) = (likely, ran, reader.interprets) {
        open.push(format!(
            "declared `interprets inert`; {} opened {}, and a trace cannot tell parsing from \
             executing",
            edge.program,
            short(&edge.path)
        ));
    }
    let builders = [
        "docker",
        "podman",
        "containerd",
        "buildkit",
        "nix",
        "bazel",
        "watchman",
    ];
    for socket in trace
        .sockets
        .iter()
        .filter(|s| builders.iter().any(|b| s.contains(b)))
    {
        open.push(format!(
            "work was handed to the daemon at {socket}: what it read is not visible"
        ));
    }

    let fix = (!missing.is_empty()).then(|| {
        let mut all: Vec<String> = reader.guards.clone();
        all.extend(gather(&missing, project));
        let quoted: Vec<String> = all.iter().map(|g| format!("\"{g}\"")).collect();
        format!(
            "reader {} in {} reads {} interprets executable",
            reader.name,
            reader.domain,
            quoted.join(", ")
        )
    });
    Ok(Conformance {
        divergences,
        open,
        edges,
        fix,
    })
}

/// What the command wrote in the project, where the agent itself cannot write.
fn outputs(trace: &Trace, surface: &Surface, project: &Path) -> BTreeSet<String> {
    let root = lang::expand("./", project);
    let new =
        |s: &&Seen| s.act == Act::Writes && lang::under(&s.path, &root) && !surface.writes(&s.path);
    trace
        .seen
        .iter()
        .filter(new)
        .map(|s| s.path.clone())
        .collect()
}

/// Accesses that the agent could influence: not what the command itself wrote.
fn influenced(trace: &Trace, surface: &Surface) -> Vec<Seen> {
    let counts = |s: &&Seen| s.act != Act::Writes && surface.writes(&s.path);
    let mut edges: Vec<Seen> = trace.seen.iter().filter(counts).cloned().collect();
    // Keep the strongest act of each program on each path.
    edges.sort_by(|a, b| (&a.path, &a.program, a.act).cmp(&(&b.path, &b.program, b.act)));
    edges.dedup_by(|b, a| a.path == b.path && a.program == b.program && a.confined == b.confined);
    edges.sort_by(|a, b| (a.act, &a.path).cmp(&(b.act, &b.path)));
    edges
}

/// At most six paths: beyond that, the top directories of the project.
fn gather(paths: &BTreeSet<String>, project: &Path) -> Vec<String> {
    let root = lang::expand("./", project);
    if paths.contains(&root) {
        return vec!["./".into()];
    }
    if paths.len() <= 6 {
        return paths.iter().map(|p| lang::shorten(p, project)).collect();
    }
    let tops = paths.iter().map(|p| {
        let short = lang::shorten(p, project);
        short.splitn(3, '/').take(2).collect::<Vec<_>>().join("/")
    });
    tops.collect::<BTreeSet<_>>().into_iter().collect()
}

/// Names come from files the agent may have created: nothing in them may act on the
/// terminal.
fn safe(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect()
            } else {
                vec![c]
            }
        })
        .collect()
}

const SCOPE: &str = "One run on this machine. It can refute the declaration; it cannot show that \
                     nobody else reads.";

pub fn render(
    found: &Conformance,
    trace: &Trace,
    command: &[&str],
    project: &Path,
    all: bool,
) -> String {
    let mut out = format!("\nobserved `{}` (exit {})\n", command.join(" "), trace.exit);
    list(
        &mut out,
        &found.edges,
        project,
        if all { usize::MAX } else { 12 },
    );
    let _ = writeln!(out, "\n{}", found.verdict().0);
    for divergence in &found.divergences {
        let _ = writeln!(out, "  [{}] {}", divergence.link, divergence.witness);
    }
    for reason in &found.open {
        let _ = writeln!(out, "  open: {reason}");
    }
    if let Some(fix) = &found.fix {
        let _ = writeln!(out, "  fix:  {fix}");
    }
    let _ = writeln!(out, "{SCOPE}");
    safe_lines(&out)
}

fn safe_lines(text: &str) -> String {
    text.split('\n').map(safe).collect::<Vec<_>>().join("\n")
}

fn list(out: &mut String, edges: &[Seen], project: &Path, most: usize) {
    for edge in edges.iter().take(most) {
        let place = if edge.confined {
            "sandboxed"
        } else {
            "unconfined"
        };
        let _ = writeln!(
            out,
            "  {:<13}{:<34} {} ({place})",
            edge.act.label(),
            lang::shorten(&edge.path, project),
            edge.program
        );
    }
    if edges.len() > most {
        let _ = writeln!(
            out,
            "  ... and {} more (`observe --all` shows them)",
            edges.len() - most
        );
    }
}

fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out + "\""
}

pub fn json(
    found: &Conformance,
    trace: &Trace,
    command: &[&str],
    reader: &str,
    project: &Path,
) -> String {
    let strings = |items: Vec<&str>| items.into_iter().map(quote).collect::<Vec<_>>().join(",");
    let divergences: Vec<String> = found
        .divergences
        .iter()
        .map(|d| format!(r#"{{"link":"{}","witness":{}}}"#, d.link, quote(&d.witness)))
        .collect();
    let observed: Vec<String> = found
        .edges
        .iter()
        .map(|e| {
            format!(
                r#"{{"path":{},"act":"{}","program":{},"confined":{}}}"#,
                quote(&lang::shorten(&e.path, project)),
                e.act.label(),
                quote(&e.program),
                e.confined
            )
        })
        .collect();
    format!(
        r#"{{"schema_version":1,"adiabatic_version":"{}","command":[{}],"exit":{},"reader":{},"verdict":"{}","scope":{},"divergences":[{}],"open":[{}],"observed":[{}]}}"#,
        env!("CARGO_PKG_VERSION"),
        strings(command.to_vec()),
        trace.exit,
        quote(reader),
        found.verdict().0,
        quote(SCOPE),
        divergences.join(","),
        strings(found.open.iter().map(String::as_str).collect()),
        observed.join(",")
    )
}

/// Writes a first policy from one run. It is cautious: the command is declared to read,
/// and execute, everything the agent writes.
pub fn learn(
    trace: &Trace,
    command: &[&str],
    trees: &[String],
    project: &Path,
) -> Result<String, String> {
    let list_of = |trees: &[String]| {
        trees
            .iter()
            .map(|t| format!("\"{t}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let program = Path::new(command[0])
        .file_name()
        .map_or("command".into(), |n| n.to_string_lossy());
    let mut name: String = program
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if name == "agent" || !name.starts_with(|c: char| c.is_ascii_alphabetic()) {
        name = format!("cmd_{name}");
    }
    let whole = trees
        .iter()
        .any(|t| lang::expand(t, project) == lang::expand("./", project));
    let base = if whole {
        String::new()
    } else {
        "    read_only \"./\"\n".into()
    };
    let secrets = [
        ".env",
        ".env.local",
        ".npmrc",
        ".pypirc",
        "credentials.json",
    ];
    let present: Vec<String> = secrets
        .iter()
        .filter(|s| project.join(s).exists())
        .map(|s| format!("    deny      \"**/{s}\"\n"))
        .collect();
    let draft = lang::parse(&format!(
        "policy \"x\" {{ filesystem {{\n{base}write {} }} }}",
        list_of(trees)
    ))?;
    let surface = lang::surface(&draft, project)?;
    let edges = influenced(trace, &surface);
    let made = gather(&outputs(trace, &surface, project), project);
    let made: Vec<String> = made
        .iter()
        .map(|p| safe(p))
        .filter(|p| !p.contains('"'))
        .collect();
    let writes = if made.is_empty() {
        String::new()
    } else {
        format!(" writes {}", list_of(&made))
    };
    let confined = !edges.is_empty() && edges.iter().all(|e| e.confined);
    let authority = if confined { "inert" } else { "run_code" };
    let mut seen = String::new();
    list(&mut seen, &edges, project, 12);
    let seen: String = seen
        .lines()
        .map(|l| format!("    //{}\n", safe(l)))
        .collect();
    let home = std::env::var("HOME").unwrap_or_default();
    let tools: BTreeSet<String> = trace
        .seen
        .iter()
        .filter(|s| s.act == Act::Runs && !home.is_empty() && lang::under(&s.path, &home))
        .filter(|s| !lang::under(&s.path, &project.to_string_lossy()))
        .map(|s| {
            lang::shorten(&s.path, project)
                .splitn(3, '/')
                .take(2)
                .collect::<Vec<_>>()
                .join("/")
        })
        .collect();
    let tools: String = tools
        .iter()
        .map(|t| {
            format!(
                "    // read_only \"{}\"   // tools used from here; may hold credentials\n",
                safe(t)
            )
        })
        .collect();
    Ok(format!(
        r#"// Drafted by `adiabatic learn -- {command}`. Read it before trusting it: it describes one
// run. Then: adiabatic prove-policy THIS_FILE
policy "{title}" {{
  filesystem {{
{base}    write     {trees}   // what the agent may change
{deny}{tools}  }}
  network none
  ipc none
  domains {{
    domain agent {{ authority: inert }}
    domain {name}_rights {{ authority: {authority}{writes} }}   // {why}
  }}
  readers {{
    // Seen in that run:
{seen}    reader {name} in {name}_rights reads {trees} interprets executable
  }}
  assert no_amplification(agent)
}}
"#,
        command = safe(&command.join(" ")).replace("//", "/ /"),
        title = name,
        trees = list_of(trees),
        deny = present.concat(),
        why = if confined {
            "it ran inside an adiabatic sandbox"
        } else {
            "it ran with your rights"
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = r#"policy "p" {
        filesystem { read_only "./" write "./src", "./scripts" }
        domains { domain ci { authority: run_code } domain boxed { } }
        readers {
          reader tests in ci reads "./src" interprets executable
          reader sandboxed in boxed reads "./src" interprets executable
          reader viewer in ci reads "./src" interprets inert
          reader gate in ci reads_all "./src", "./approvals" interprets executable
        }
        unread "./scripts"
    }"#;

    fn seen(act: Act, path: &str, program: &str, confined: bool) -> Seen {
        Seen {
            path: format!("/p/{path}"),
            act,
            program: program.into(),
            confined,
        }
    }

    fn check(reader: &str, seen: &[Seen]) -> Conformance {
        let policy = lang::parse(POLICY).unwrap();
        let trace = Trace {
            seen: seen.iter().cloned().collect(),
            ..Trace::default()
        };
        compare(
            &policy,
            pick(&policy, Some(reader)).unwrap(),
            &trace,
            Path::new("/p"),
        )
        .unwrap()
    }

    fn says(found: &Conformance, word: &str) -> bool {
        found.divergences.iter().any(|d| d.witness.contains(word))
    }

    use Act::*;

    #[test]
    fn a_faithful_run_conforms() {
        let run = [
            seen(LikelyRuns, "src/a.py", "python3", false),
            seen(Reads, "README.md", "cat", false), // the agent cannot write it
            seen(Writes, "scripts/out", "make", false), // the agent can write there anyway
        ];
        assert_eq!(check("tests", &run).verdict(), ("CONFORMS", 0));
        let built = [run[0].clone(), seen(Writes, "dist/app", "make", false)];
        assert!(says(&check("tests", &built), "writes \"./dist/app\""));
    }

    #[test]
    fn an_undeclared_tree_is_a_witness_even_when_the_file_is_missing() {
        let found = check("tests", &[seen(LooksFor, "scripts/hook.sh", "make", false)]);
        assert_eq!(found.verdict().1, 1);
        assert!(says(&found, "could create") && says(&found, "unread"));
        assert!(found
            .fix
            .unwrap()
            .contains("\"./src\", \"./scripts/hook.sh\""));
    }

    #[test]
    fn claims_of_weakness_are_tested() {
        let ran = |confined| [seen(Runs, "src/run", "sh", confined)];
        assert!(says(&check("viewer", &ran(false)), "interprets inert"));
        assert!(says(
            &check("sandboxed", &ran(false)),
            "outside any sandbox"
        ));
        assert_eq!(check("sandboxed", &ran(true)).verdict().1, 0);
        // A linter opens the same files as an interpreter: not settled, so not green.
        let parsed = [seen(LikelyRuns, "src/a.py", "python3", false)];
        assert_eq!(check("viewer", &parsed).verdict(), ("NO_CONCLUSION", 2));
    }

    #[test]
    fn a_two_person_rule_must_consult_both() {
        let code = seen(Runs, "src/run", "sh", false);
        assert!(says(
            &check("gate", std::slice::from_ref(&code)),
            "never looked at"
        ));
        let approval = seen(Checks, "approvals/ok", "sh", false);
        assert_eq!(check("gate", &[code, approval]).verdict().1, 0);
    }

    #[test]
    fn silence_is_not_conformity() {
        assert_eq!(check("tests", &[]).verdict(), ("NO_CONCLUSION", 2));
        let policy = lang::parse(POLICY).unwrap();
        let trace = Trace {
            seen: [seen(Reads, "src/a", "docker", false)].into(),
            sockets: ["/var/run/docker.sock".to_string()].into(),
            exit: 3,
            ..Trace::default()
        };
        let found = compare(&policy, &policy.readers[0], &trace, Path::new("/p")).unwrap();
        assert_eq!((found.verdict().1, found.open.len()), (2, 2));
    }

    #[test]
    fn a_learned_policy_parses_and_names_cannot_escape() {
        let evil = seen(Reads, "src/\u{1b}[2J\n}\" evil", "sh", false);
        let trace = Trace {
            seen: [evil].into(),
            ..Trace::default()
        };
        let text = learn(
            &trace,
            &["./7z", "a\nb"],
            &["./src".into()],
            Path::new("/p"),
        )
        .unwrap();
        assert!(!text.contains('\u{1b}'));
        let policy = lang::parse(&text).unwrap();
        assert_eq!(policy.readers[0].name, "cmd_7z");
    }
}
