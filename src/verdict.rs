//! The two verdicts on a policy: the wall, and whoever reads what crosses it.
//!
//! They are never merged into one word. A proved wall with a reader nobody declared, or
//! with a person reading free text, is not a proof of safety, and the exit code says so.

use crate::lang::{self, Assertion, Compiled, Policy};
use crate::model::{self, Access, Model};
use crate::readers::{self, Authority, Reached};
use std::path::Path;

pub enum Wall {
    /// Number of properties proved.
    Proved(usize),
    Refuted(String, String),
    NoConclusion(String),
}

pub struct Report {
    pub wall: Wall,
    /// Readers whose authority exceeds the agent's.
    pub reached: Vec<Reached>,
    /// Trees the agent writes and about which the policy says nothing.
    pub uncovered: Vec<String>,
    /// `assert no_amplification(agent)` is present.
    pub strict: bool,
    pub notes: Vec<String>,
    compiled: Option<Compiled>,
}

impl Report {
    /// 0: wall proved and readers closed. 1: something is refuted, with a witness.
    /// 2: no conclusion, which includes an unbounded or an undeclared reader.
    pub fn exit_code(&self) -> u8 {
        let amplified = self
            .reached
            .iter()
            .any(|r| r.authority < Authority::Unbounded);
        match &self.wall {
            Wall::Refuted(..) => 1,
            Wall::NoConclusion(_) => 2,
            Wall::Proved(_) if self.strict && amplified => 1,
            Wall::Proved(_)
                if self
                    .reached
                    .iter()
                    .any(|r| r.authority == Authority::Unbounded) =>
            {
                2
            }
            Wall::Proved(_) if !self.uncovered.is_empty() => 2,
            Wall::Proved(_) => 0,
        }
    }
}

pub fn prove_policy(policy: &Policy, project: &Path) -> Report {
    let mut report = Report {
        wall: Wall::Proved(0),
        reached: Vec::new(),
        uncovered: Vec::new(),
        strict: policy.asserts.contains(&Assertion::NoAmplification),
        notes: Vec::new(),
        compiled: None,
    };
    let compiled = match lang::compile(policy, project) {
        Ok(compiled) => compiled,
        Err(e) => {
            report.wall = Wall::NoConclusion(e);
            return report;
        }
    };
    report.wall = prove_wall(policy, project, &compiled).unwrap_or_else(Wall::NoConclusion);

    let full = |list: &[String]| list.iter().map(|p| lang::expand(p, project)).collect();
    let (mut domains, mut declared) = (policy.domains.clone(), policy.readers.clone());
    domains.iter_mut().for_each(|d| d.writes = full(&d.writes));
    declared.iter_mut().for_each(|r| r.guards = full(&r.guards));
    let surface = match lang::surface(policy, project) {
        Ok(surface) => surface,
        Err(e) => {
            report.wall = Wall::NoConclusion(e);
            return report;
        }
    };
    report.reached = readers::reach(&domains, &declared, |guard| surface.touches(guard));
    report.reached.retain(|r| r.authority > Authority::Inert);

    let unread: Vec<String> = full(&policy.unread);
    let known: Vec<&String> = declared
        .iter()
        .flat_map(|r| &r.guards)
        .chain(&unread)
        .collect();
    let orphan = |w: &&String| !known.iter().any(|k| lang::under(w, k));
    report.uncovered = compiled.writable.iter().filter(orphan).cloned().collect();

    report.notes.extend(compiled.notes.iter().cloned());
    if policy.network {
        report
            .notes
            .push("network full: what the program can read, it can send".into());
    }
    if policy.host_ipc {
        report
            .notes
            .push("ipc host: shared memory is common with the host".into());
    }
    if !policy.channels.is_empty() {
        let bits = crate::capacity::min_cut_bits(&policy.channels, "agent", "world");
        report.notes.push(format!(
            "declared channels let at most {bits} bits out (min-cut agent -> world); nothing \
             enforces the declared capacities"
        ));
    }
    report.compiled = Some(compiled);
    report
}

/// Proves the policy on the compiled command, so the compiler need not be trusted.
fn prove_wall(policy: &Policy, project: &Path, compiled: &Compiled) -> Result<Wall, String> {
    let command: Vec<&str> = compiled.argv.iter().map(String::as_str).collect();
    let writable: Vec<&Path> = compiled.writable.iter().map(Path::new).collect();
    let allowed: Vec<&str> = compiled.readable.iter().map(String::as_str).collect();
    let mut findings: Vec<(String, Option<String>)> =
        model::wall_findings(&command, Some(&writable), &allowed)?
            .into_iter()
            .filter(|(name, _)| match *name {
                "host-network-unreachable" => !policy.network,
                "host-ipc-unreachable" => !policy.host_ipc,
                _ => true,
            })
            .map(|(name, witness)| (name.to_string(), witness))
            .collect();
    let model = Model::parse(&command)?;
    let short = |w: std::path::PathBuf| lang::shorten(&w.to_string_lossy(), project);
    for (path, reopened) in &compiled.denied {
        let except: Vec<&Path> = reopened.iter().map(Path::new).collect();
        let witness = model.counterexample(Path::new(path), &except, |a| a == Access::Hidden);
        findings.push((
            format!("deny {}", lang::shorten(path, project)),
            witness.map(short),
        ));
    }
    for path in &compiled.readable {
        let except: Vec<&Path> = writable
            .iter()
            .copied()
            .filter(|w| w.starts_with(path))
            .collect();
        let sealed = |a| a != Access::ReadWrite;
        let witness = model.counterexample(Path::new(path), &except, sealed);
        findings.push((
            format!("read_only {}", lang::shorten(path, project)),
            witness.map(short),
        ));
    }
    for assertion in &policy.asserts {
        match assertion {
            Assertion::ReadOnly(path) => {
                let root = lang::expand(path, project);
                let sealed = |a| a != Access::ReadWrite;
                let witness = model.counterexample(Path::new(&root), &[], sealed);
                findings.push((format!("assert read_only(\"{path}\")"), witness.map(short)));
            }
            // `write-confinement` above is this property; the other one is about readers.
            Assertion::NoEscape | Assertion::NoAmplification => {}
        }
    }
    let count = findings.len();
    let refuted = findings
        .into_iter()
        .find_map(|(name, witness)| Some((name, witness?)));
    Ok(refuted.map_or(Wall::Proved(count), |(name, why)| Wall::Refuted(name, why)))
}

/// Proves the wall, then launches exactly the command that was proved. The verdict on
/// readers is printed but does not stop a confined execution: it is about afterwards.
pub fn run_policy(
    policy: &Policy,
    project: &Path,
    program: &[&str],
    allow_root: bool,
) -> Result<u8, String> {
    model::refuse_root(allow_root)?;
    let report = prove_policy(policy, project);
    let compiled = match (&report.wall, &report.compiled) {
        (Wall::Proved(_), Some(compiled)) => compiled,
        (Wall::Refuted(name, why), _) => {
            return Err(format!("not launched, {name} is refuted: {why}"))
        }
        (Wall::NoConclusion(why), _) => return Err(format!("not launched: {why}")),
        _ => return Err("not launched".into()),
    };
    if report.exit_code() != 0 {
        eprintln!("adiabatic: wall proved; readers are not closed (see `adiabatic prove-policy`)");
    }
    let command: Vec<&str> = compiled.argv.iter().map(String::as_str).collect();
    let writable: Vec<&Path> = compiled.writable.iter().map(Path::new).collect();
    let limits = model::Limits {
        cpu_seconds: policy.max_cpu_seconds,
        memory_bytes: policy.max_memory_bytes,
    };
    model::launch(&command, program, limits, &writable)
}

/// The report for a terminal, ending with what to do next.
pub fn render(report: &Report, project: &Path) -> String {
    let short = |path: &str| {
        if path.starts_with('/') {
            lang::shorten(path, project)
        } else {
            path.to_string()
        }
    };
    let mut out = String::new();
    let mut next = Vec::new();
    let mut line = |label: &str, text: String| out += &format!("{label:<18}{text}\n");
    match &report.wall {
        Wall::Proved(n) => line("SANDBOX_PROVED", format!("{n} properties, for every path")),
        Wall::Refuted(name, why) => {
            line("REFUTED", format!("{name}: {}", short(why)));
            next.push("tighten the rule that exposes this path, then prove again".to_string());
        }
        Wall::NoConclusion(why) => line("NO_CONCLUSION", why.clone()),
    }
    for reached in &report.reached {
        let path: Vec<String> = reached.path.iter().map(|p| short(p)).collect();
        let chain = format!("agent -> {}", path.join(" -> "));
        if reached.authority == Authority::Unbounded {
            line(
                "READER_UNBOUNDED",
                format!("{chain}: no proof covers a person reading freely"),
            );
            next.push(format!(
                "`{}` must decide alone: limit what it can trigger, not what it reads",
                reached.reader
            ));
        } else {
            let label = if report.strict {
                "REFUTED"
            } else {
                "READER_AMPLIFIES"
            };
            line(
                label,
                format!("{chain}, with {} authority", reached.authority),
            );
            next.push(format!(
                "run `{}` inside `adiabatic run-policy`, then give its domain `authority: inert`",
                reached.reader
            ));
        }
    }
    for tree in &report.uncovered {
        line(
            "READERS_UNKNOWN",
            format!("nothing says who reads {}", short(tree)),
        );
        next.push("find out: adiabatic learn -- <the command that uses it, e.g. make test>".into());
    }
    if report.reached.is_empty() && report.uncovered.is_empty() && report.compiled.is_some() {
        line(
            "READERS_CLOSED",
            "as declared; `adiabatic observe` checks the declaration".into(),
        );
    }
    for note in &report.notes {
        line("note", note.clone());
    }
    next.dedup();
    for step in next {
        line("next", step);
    }
    out + "Relative to the model and its hypotheses: docs/theory.md\n"
}
