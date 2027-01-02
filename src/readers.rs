//! The reader graph and its closure `Auth*`.
//!
//! A wall confines *execution*. It says nothing about who reads, later and elsewhere,
//! what the confined program wrote. An artifact the agent writes into a shared tree is
//! interpreted by a downstream reader — CI, a maintainer, another agent — with that
//! reader's authority. So the unit of analysis is the pair (wall, reader graph).
//!
//! We model a finite set of domains, each with an authority, and edges "the agent can
//! influence this reader". `Auth*(agent)` is the join of the authorities reachable from
//! the agent. Non-amplification asks that this closure add nothing. Everything here is a
//! finite reachability computation: decidable in linear time. What stays undecidable is
//! judging whether a given artifact is benign (Rice) — which we never attempt.

use std::collections::BTreeMap;
use std::fmt;

/// A total order of authority. Reading a text file gives a human `Unbounded` power,
/// because prose is a program for a person; an executable read by CI gives `RunCode`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Authority {
    /// Can observe data, cause no effect outside itself.
    Inert,
    /// Can read data and act on it within fixed, enumerated bounds.
    ReadData,
    /// Can run arbitrary code with its own privileges.
    RunCode,
    /// Not bounded by any enumeration. A human reading free text is the canonical case.
    Unbounded,
}

impl Authority {
    pub fn parse(word: &str) -> Option<Authority> {
        Some(match word {
            "inert" => Authority::Inert,
            "read_data" => Authority::ReadData,
            "run_code" => Authority::RunCode,
            "unbounded" => Authority::Unbounded,
            _ => return None,
        })
    }
}

impl fmt::Display for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let word = match self {
            Authority::Inert => "inert",
            Authority::ReadData => "read_data",
            Authority::RunCode => "run_code",
            Authority::Unbounded => "unbounded",
        };
        f.write_str(word)
    }
}

/// How a reader treats what it reads. An inert reader only looks; an executing reader
/// runs it, so the agent's bytes become the reader's actions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Interpret {
    Inert,
    Executable,
}

#[derive(Debug)]
pub struct Domain {
    pub name: String,
    pub authority: Authority,
}

#[derive(Debug)]
pub struct Reader {
    pub name: String,
    pub domain: String,
    /// The path prefix this reader consumes (already resolved to an absolute prefix).
    pub reads: String,
    pub interprets: Interpret,
}

/// The decided relation of the agent to its downstream readers.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Closure {
    /// No reachable reader exceeds the agent's own authority.
    NonAmplifying,
    /// A reachable reader runs with bounded but strictly greater authority.
    /// Carries the witness edge (reader, authority).
    Amplifies(String, Authority),
    /// A reachable reader is an unbounded interpreter. Safety cannot be closed.
    Unbounded(String),
}

/// Computes `Auth*(agent)` over the graph and classifies it.
///
/// An edge agent -> reader exists when the reader consumes a path the agent can write
/// (a `cow_write` prefix) and either executes it or is itself unbounded. `agent_authority`
/// is the authority of the agent domain itself (what it may already do outside the wall).
pub fn close(
    agent_authority: Authority,
    domains: &[Domain],
    readers: &[Reader],
    writable: &[String],
) -> Closure {
    let authority_of: BTreeMap<&str, Authority> = domains
        .iter()
        .map(|d| (d.name.as_str(), d.authority))
        .collect();

    // Worst reachable reader first keeps the witness meaningful.
    let mut amplifier: Option<(&str, Authority)> = None;
    let mut unbounded: Option<&str> = None;
    for reader in readers {
        let reaches_agent_output = writable.iter().any(|w| prefix_overlaps(w, &reader.reads));
        if !reaches_agent_output {
            continue;
        }
        let authority = authority_of
            .get(reader.domain.as_str())
            .copied()
            .unwrap_or(Authority::Inert);
        let transmits =
            reader.interprets == Interpret::Executable || authority == Authority::Unbounded;
        if !transmits || authority <= agent_authority {
            continue;
        }
        if authority == Authority::Unbounded {
            unbounded = Some(&reader.name);
        } else if amplifier.map_or(true, |(_, a)| authority > a) {
            amplifier = Some((&reader.name, authority));
        }
    }
    if let Some(name) = unbounded {
        Closure::Unbounded(name.to_string())
    } else if let Some((name, authority)) = amplifier {
        Closure::Amplifies(name.to_string(), authority)
    } else {
        Closure::NonAmplifying
    }
}

/// Two path prefixes overlap if one contains the other. A reader of `./` consumes a
/// writable `./src`; a reader of `./src` consumes a writable `./`.
fn prefix_overlaps(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim_end_matches('/'), b.trim_end_matches('/'));
    a == b || starts_under(a, b) || starts_under(b, a)
}

fn starts_under(child: &str, parent: &str) -> bool {
    child
        .strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(name: &str, authority: Authority) -> Domain {
        Domain {
            name: name.into(),
            authority,
        }
    }
    fn reader(name: &str, domain: &str, reads: &str, interprets: Interpret) -> Reader {
        Reader {
            name: name.into(),
            domain: domain.into(),
            reads: reads.into(),
            interprets,
        }
    }

    #[test]
    fn an_executing_ci_reader_amplifies_an_inert_agent() {
        let domains = [
            domain("agent", Authority::Inert),
            domain("ci", Authority::RunCode),
        ];
        let readers = [reader("tests", "ci", "/p/src", Interpret::Executable)];
        let verdict = close(Authority::Inert, &domains, &readers, &["/p".into()]);
        assert_eq!(
            verdict,
            Closure::Amplifies("tests".into(), Authority::RunCode)
        );
    }

    #[test]
    fn a_human_reading_text_is_unbounded() {
        let domains = [
            domain("agent", Authority::Inert),
            domain("human", Authority::Unbounded),
        ];
        // Even as inert interpretation, an unbounded domain transmits: prose persuades.
        let readers = [reader("review", "human", "/p", Interpret::Inert)];
        let verdict = close(Authority::Inert, &domains, &readers, &["/p/src".into()]);
        assert_eq!(verdict, Closure::Unbounded("review".into()));
    }

    #[test]
    fn a_reader_of_an_unwritable_tree_is_not_an_edge() {
        let domains = [
            domain("agent", Authority::Inert),
            domain("ci", Authority::RunCode),
        ];
        let readers = [reader("tests", "ci", "/other", Interpret::Executable)];
        let verdict = close(Authority::Inert, &domains, &readers, &["/p".into()]);
        assert_eq!(verdict, Closure::NonAmplifying);
    }

    #[test]
    fn inert_readers_below_the_agent_do_not_amplify() {
        let domains = [
            domain("agent", Authority::RunCode),
            domain("log", Authority::ReadData),
        ];
        let readers = [reader("indexer", "log", "/p", Interpret::Executable)];
        let verdict = close(Authority::RunCode, &domains, &readers, &["/p".into()]);
        assert_eq!(verdict, Closure::NonAmplifying);
    }
}
