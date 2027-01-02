//! Combining the two proofs: the execution wall and the reader closure.
//!
//! A global `PROVED` is dishonest whenever a reachable reader is an unbounded
//! interpreter (a human reading free text). So the verdict has two axes, reported
//! separately, and the combined exit code never hides an unbounded reader behind a
//! proved wall.

use crate::lang::{self, Policy};
use crate::model;
use crate::readers::{self, Authority, Closure};
use std::path::PathBuf;

pub enum Sandbox {
    Proved,
    Refuted(String, String),
    NoConclusion(String),
}

pub struct Report {
    pub sandbox: Sandbox,
    pub readers: Option<Closure>,
    pub notes: Vec<String>,
    /// Set when the policy asserts `no_amplification`: then an amplifying reader is a
    /// refutation, not merely a note.
    pub amplification_asserted: bool,
}

impl Report {
    /// 0: wall proved and readers closed. 1: a wall property or an asserted
    /// non-amplification is refuted, with a witness. 2: no conclusion, or an
    /// unbounded reader (proved wall, but safety cannot be closed).
    pub fn exit_code(&self) -> u8 {
        match (&self.sandbox, &self.readers) {
            (Sandbox::Refuted(..), _) => 1,
            (Sandbox::NoConclusion(_), _) => 2,
            (Sandbox::Proved, Some(Closure::Amplifies(..))) if self.amplification_asserted => 1,
            (Sandbox::Proved, Some(Closure::Unbounded(_))) => 2,
            (Sandbox::Proved, _) => 0,
        }
    }
}

/// Proves a policy: compiles it, checks the wall, then closes the reader graph.
pub fn prove_policy(policy: &Policy) -> Report {
    let (_, project) = match model::places() {
        Ok(pair) => pair,
        Err(e) => {
            return Report {
                sandbox: Sandbox::NoConclusion(e),
                readers: None,
                notes: Vec::new(),
                amplification_asserted: false,
            }
        }
    };
    let amplification_asserted = policy
        .asserts
        .iter()
        .any(|a| matches!(a, lang::Assertion::NoAmplification(_)));

    let compiled = match lang::compile(policy, &project) {
        Ok(c) => c,
        Err(e) => {
            return Report {
                sandbox: Sandbox::NoConclusion(e),
                readers: None,
                notes: Vec::new(),
                amplification_asserted,
            }
        }
    };

    // Read-only rules become extra readable trees; cow_write rules, extra writable ones.
    let read_only: Vec<PathBuf> = compiled
        .argv
        .windows(3)
        .filter(|w| w[0] == "--ro-bind" && w[1] == w[2] && !is_system(&w[1]))
        .map(|w| PathBuf::from(&w[1]))
        .collect();
    let extra_writable: Vec<PathBuf> = compiled
        .writable
        .iter()
        .skip(1)
        .map(PathBuf::from)
        .collect();
    let read_only_refs: Vec<&str> = read_only.iter().filter_map(|p| p.to_str()).collect();

    let command: Vec<&str> = compiled.argv.iter().map(String::as_str).collect();
    let sandbox = match model::wall_findings(&command, &extra_writable, &read_only_refs) {
        Ok(findings) => match findings.into_iter().find_map(|(p, w)| Some((p, w?))) {
            Some((property, why)) => Sandbox::Refuted(property.to_string(), why),
            None => Sandbox::Proved,
        },
        Err(e) => Sandbox::NoConclusion(e),
    };

    // Resolve reader paths the same way the mounts were, so prefixes line up with the
    // absolute `writable` set. The agent's own authority is inert outside its wall.
    let readers_resolved: Vec<readers::Reader> = policy
        .readers
        .iter()
        .map(|r| readers::Reader {
            name: r.name.clone(),
            domain: r.domain.clone(),
            reads: lang::expand(&r.reads, &project),
            interprets: r.interprets,
        })
        .collect();
    let closure = readers::close(
        Authority::Inert,
        &policy.domains,
        &readers_resolved,
        &compiled.writable,
    );
    Report {
        sandbox,
        readers: Some(closure),
        notes: compiled.notes,
        amplification_asserted,
    }
}

/// Proves a policy and, only if the wall holds, launches the program inside it with the
/// policy's resource limits. The reader verdict is advisory here: it is printed, but an
/// amplifying or unbounded reader does not stop a confined *execution* — it warns about
/// what happens to the output afterwards.
pub fn run_policy(policy: &Policy, program: &[&str]) -> Result<u8, String> {
    let report = prove_policy(policy);
    eprint!("{}", render(&report));
    match &report.sandbox {
        Sandbox::Refuted(property, why) => {
            return Err(format!("refusing to launch, {property} is refuted: {why}"))
        }
        Sandbox::NoConclusion(why) => return Err(why.clone()),
        Sandbox::Proved => {}
    }
    let (_, project) = model::places()?;
    let compiled = lang::compile(policy, &project)?;
    let command: Vec<&str> = compiled.argv.iter().map(String::as_str).collect();
    let limits = model::Limits {
        cpu_seconds: policy.max_cpu_seconds,
        memory_bytes: policy.max_memory_bytes,
    };
    model::launch(&command, program, limits)
}

fn is_system(path: &str) -> bool {
    matches!(
        path,
        "/usr" | "/etc" | "/bin" | "/sbin" | "/lib" | "/lib64" | "/proc/sys"
    )
}

/// Renders the report for the terminal.
pub fn render(report: &Report) -> String {
    let mut out = String::new();
    match &report.sandbox {
        Sandbox::Proved => out.push_str("SANDBOX_PROVED   every wall property holds\n"),
        Sandbox::Refuted(property, why) => {
            out.push_str(&format!("REFUTED          {property}: {why}\n"));
        }
        Sandbox::NoConclusion(why) => out.push_str(&format!("NO_CONCLUSION    {why}\n")),
    }
    if let Some(closure) = &report.readers {
        match closure {
            Closure::NonAmplifying => {
                out.push_str("READERS_CLOSED   no reader exceeds the agent's authority\n");
            }
            Closure::Amplifies(reader, authority) => {
                let verb = if report.amplification_asserted {
                    "REFUTED"
                } else {
                    "READER_AMPLIFIES"
                };
                out.push_str(&format!(
                    "{verb}          reader `{reader}` runs the agent's output with {authority} authority\n"
                ));
            }
            Closure::Unbounded(reader) => {
                out.push_str(&format!(
                    "READER_UNBOUNDED reader `{reader}` is an unbounded interpreter; safety cannot be closed\n"
                ));
            }
        }
    }
    for note in &report.notes {
        out.push_str(&format!("note: {note}\n"));
    }
    out.push_str(
        "Relative to the model, its hypotheses (docs/theory.md) and the declared readers.\n",
    );
    out
}
