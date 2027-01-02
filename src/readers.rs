//! The reader graph and its closure `Auth*`.
//!
//! A wall confines *execution*. It says nothing about who reads, later and elsewhere,
//! what the confined program wrote. An artifact the agent writes into a shared tree is
//! interpreted by a downstream reader — CI, a maintainer, another agent — with that
//! reader's authority. So the unit of analysis is the pair (wall, reader graph).
//!
//! `Auth*(agent)` is the authority the agent can reach by influencing readers, taken as a
//! least fixpoint so that chains compose: the agent drives CI, CI writes a script, a
//! deploy reader runs it. Three refinements make the model faithful:
//!
//!   * **Conjunctive delegation.** A reader may need *all* of several guard trees. A
//!     two-person-rule gate needs the agent's artifact AND an independent approval the
//!     agent cannot write, so it does not amplify the agent.
//!   * **Domain write targets.** Whatever a reader writes after reading the agent's output
//!     carries the agent's influence, even if the reader executed nothing: a copy is enough.
//!   * **Declassification gates.** A reader marked as sanitising consumes the agent's
//!     output but its emissions are endorsed, so it fires without extending the chain.
//!
//! The fixpoint is monotone over a finite lattice, hence reached in finitely many steps:
//! decidable in polynomial time. What stays undecidable is judging an artifact benign
//! (Rice), which we never attempt — we bound the reader's authority instead.

use std::fmt;
use std::path::Path;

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

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Domain {
    pub name: String,
    pub authority: Authority,
    /// Trees this domain writes after reading. They carry influence further.
    pub writes: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Reader {
    pub name: String,
    pub domain: String,
    pub guards: Vec<String>,
    /// `reads_all`: acts only when every guard agrees (a two-person rule). Otherwise one
    /// guard is enough, which is the ordinary meaning of reading several directories.
    pub all: bool,
    pub interprets: Interpret,
    /// A trusted sanitiser: what it writes no longer carries the agent's influence.
    pub declassifies: bool,
}

/// A reader whose authority the agent can borrow, and how.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Reached {
    pub reader: String,
    pub authority: Authority,
    /// Trees and readers in turn, from the agent's own tree to this reader.
    pub path: Vec<String>,
}

/// Trees carrying influence, each with the path that brought it there.
type Influence = Vec<(String, Vec<String>)>;

/// The least fixpoint. `agent(guard)` says whether the agent itself can write something
/// under `guard` or above it. Each pass settles at least one reader, so it terminates.
pub fn reach(domains: &[Domain], readers: &[Reader], agent: impl Fn(&str) -> bool) -> Vec<Reached> {
    let refs: Vec<&Reader> = readers.iter().collect();
    spread(domains, refs, &agent, &mut Vec::new())
}

fn spread(
    domains: &[Domain],
    mut pending: Vec<&Reader>,
    agent: &impl Fn(&str) -> bool,
    influence: &mut Influence,
) -> Vec<Reached> {
    let mut reached = Vec::new();
    loop {
        let before = pending.len();
        pending.retain(|reader| {
            let source = |guard: &String| -> Option<Vec<String>> {
                if agent(guard) {
                    return Some(vec![guard.clone()]);
                }
                let via = influence.iter().find(|(tree, _)| overlap(tree, guard));
                via.map(|(tree, path)| [path.clone(), vec![tree.clone()]].concat())
            };
            let sources: Vec<Option<Vec<String>>> = reader.guards.iter().map(source).collect();
            let touched = if reader.all {
                !sources.is_empty() && sources.iter().all(Option::is_some)
            } else {
                sources.iter().any(Option::is_some)
            };
            if !touched {
                return true;
            }
            let mut path = sources.into_iter().flatten().next().unwrap_or_default();
            path.push(reader.name.clone());
            let domain = domains.iter().find(|d| d.name == reader.domain);
            let authority = domain.map_or(Authority::Unbounded, |d| d.authority);
            // Prose persuades a person, so an unbounded reader acts without executing.
            if reader.interprets == Interpret::Executable || authority == Authority::Unbounded {
                reached.push(Reached {
                    reader: reader.name.clone(),
                    authority,
                    path: path.clone(),
                });
            }
            if !reader.declassifies {
                let writes = domain.map(|d| d.writes.clone()).unwrap_or_default();
                influence.extend(writes.into_iter().map(|tree| (tree, path.clone())));
            }
            false
        });
        if pending.len() == before {
            return reached;
        }
    }
}

/// Revocation with persistence. A reader with `Some(t)` is revoked after epoch `t`, but
/// what was written while it was active stays. Returns everything reached at any epoch.
/// Only a fixed number of epochs is decided here.
pub fn reach_over_time(
    domains: &[Domain],
    readers: &[(Reader, Option<u32>)],
    agent: impl Fn(&str) -> bool,
    epochs: u32,
) -> Vec<Reached> {
    let (mut influence, mut all) = (Vec::new(), Vec::new());
    for epoch in 0..epochs {
        let active = readers
            .iter()
            .filter(|(_, until)| until.map_or(true, |t| epoch <= t));
        let refs = active.map(|(reader, _)| reader).collect();
        for reached in spread(domains, refs, &agent, &mut influence) {
            if !all.iter().any(|r: &Reached| r.reader == reached.reader) {
                all.push(reached);
            }
        }
    }
    all
}

/// One tree contains the other.
pub fn overlap(a: &str, b: &str) -> bool {
    Path::new(a).starts_with(b) || Path::new(b).starts_with(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(name: &str, authority: Authority, writes: &[&str]) -> Domain {
        let writes = writes.iter().map(|s| s.to_string()).collect();
        Domain {
            name: name.into(),
            authority,
            writes,
        }
    }

    fn reader(name: &str, domain: &str, guards: &[&str], interprets: Interpret) -> Reader {
        Reader {
            name: name.into(),
            domain: domain.into(),
            guards: guards.iter().map(|s| s.to_string()).collect(),
            all: false,
            interprets,
            declassifies: false,
        }
    }

    fn writes(tree: &'static str) -> impl Fn(&str) -> bool {
        move |guard| overlap(tree, guard)
    }

    fn names(reached: &[Reached]) -> Vec<&str> {
        reached.iter().map(|r| r.reader.as_str()).collect()
    }

    use Interpret::{Executable, Inert};

    #[test]
    fn executing_lends_authority_and_displaying_does_not() {
        let domains = [domain("ci", Authority::RunCode, &[])];
        let readers = [
            reader("tests", "ci", &["/p/src"], Executable),
            reader("viewer", "ci", &["/p/src"], Inert),
            reader("elsewhere", "ci", &["/other"], Executable),
        ];
        let reached = reach(&domains, &readers, writes("/p"));
        assert_eq!(names(&reached), ["tests"]);
        assert_eq!(reached[0].path, ["/p/src", "tests"]);
    }

    #[test]
    fn a_person_is_reached_by_text_alone() {
        let domains = [domain("human", Authority::Unbounded, &[])];
        let readers = [reader("review", "human", &["/p"], Inert)];
        let reached = reach(&domains, &readers, writes("/p/src"));
        assert_eq!(reached[0].authority, Authority::Unbounded);
    }

    #[test]
    fn several_guards_mean_any_unless_all_are_required() {
        let domains = [domain("deploy", Authority::RunCode, &[])];
        let mut gate = reader("gate", "deploy", &["/p/src", "/approvals"], Executable);
        assert_eq!(
            names(&reach(&domains, &[gate.clone()], writes("/p/src"))),
            ["gate"]
        );
        gate.all = true;
        assert!(reach(&domains, &[gate.clone()], writes("/p/src")).is_empty());
        assert_eq!(names(&reach(&domains, &[gate], writes("/"))), ["gate"]);
    }

    #[test]
    fn a_copy_carries_influence_even_if_nothing_was_executed() {
        let domains = [
            domain("copier", Authority::ReadData, &["/deploy"]),
            domain("admin", Authority::RunCode, &[]),
        ];
        let mut copy = reader("copy", "copier", &["/p/src"], Inert);
        let release = reader("release", "admin", &["/deploy"], Executable);
        let reached = reach(&domains, &[release.clone(), copy.clone()], writes("/p/src"));
        assert_eq!(names(&reached), ["release"]);
        assert_eq!(reached[0].path, ["/p/src", "copy", "/deploy", "release"]);
        copy.declassifies = true;
        assert!(reach(&domains, &[release, copy], writes("/p/src")).is_empty());
    }

    #[test]
    fn revocation_does_not_recall_what_was_already_written() {
        let domains = [
            domain("ci", Authority::RunCode, &["/deploy"]),
            domain("admin", Authority::Unbounded, &[]),
        ];
        let build = reader("build", "ci", &["/p/src"], Executable);
        let release = reader("release", "admin", &["/deploy"], Executable);
        let history = [(release.clone(), None), (build.clone(), Some(0))];
        let reached = reach_over_time(&domains, &history, writes("/p/src"), 2);
        assert_eq!(names(&reached), ["build", "release"]);
        // Without persistence, the second epoch alone would look safe.
        assert!(reach(&domains, &[release], writes("/p/src")).is_empty());
    }

    /// The fixpoint against an independent method: enumerate every chain of readers.
    #[test]
    fn the_fixpoint_agrees_with_enumerating_chains() {
        fn chains(ds: &[Domain], rs: &[Reader], tree: &str, used: u32, out: &mut Vec<String>) {
            for (i, r) in rs.iter().enumerate() {
                if used & (1 << i) != 0 || !r.guards.iter().any(|g| overlap(tree, g)) {
                    continue;
                }
                if r.interprets == Executable {
                    out.push(r.name.clone());
                }
                if !r.declassifies {
                    for w in &ds.iter().find(|d| d.name == r.domain).unwrap().writes {
                        chains(ds, rs, w, used | (1 << i), out);
                    }
                }
            }
        }
        let trees = ["/a", "/b", "/c", "/d"];
        let mut seed = 11u64;
        let mut random = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n) as usize
        };
        for _ in 0..3000 {
            let domains: Vec<Domain> = (0..4)
                .map(|i| {
                    domain(
                        &format!("d{i}"),
                        Authority::RunCode,
                        &[trees[random(4)]][random(2)..],
                    )
                })
                .collect();
            let readers: Vec<Reader> = (0..5)
                .map(|i| {
                    let way = if random(2) == 0 { Executable } else { Inert };
                    let guards = [trees[random(4)], trees[random(4)]];
                    let mut r = reader(&format!("r{i}"), &format!("d{}", random(4)), &guards, way);
                    r.declassifies = random(4) == 0;
                    r
                })
                .collect();
            let reached = reach(&domains, &readers, writes("/a"));
            let mut found: Vec<String> = reached.into_iter().map(|r| r.reader).collect();
            let mut expected = Vec::new();
            chains(&domains, &readers, "/a", 0, &mut expected);
            found.sort();
            expected.sort();
            expected.dedup();
            assert_eq!(found, expected);
        }
    }
}
