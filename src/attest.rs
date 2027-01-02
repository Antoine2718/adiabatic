//! End-to-end attestation: where the proof ends and observation begins, and how to
//! classify a divergence between the two.
//!
//! The chain has four links — policy, compiled command, kernel reality, downstream
//! readers — and a guarantee is only as strong as the weakest. `prove` covers the first
//! two (the policy and the mount model of the command). `conform` and `falsify` test the
//! third (model against kernel). `observe` tests the fourth: it traces a real downstream
//! command and compares what it touched with the declared readers. Every divergence is
//! charged to one link, so a witness can be filed instead of argued about.
//!
//! This module is the vocabulary and the decision procedure; it does no tracing.

use std::fmt;

/// The link a divergence is charged to. Ordered from the one we control best to the one
/// we control least.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Link {
    /// The policy compiled to the wrong command: our bug, fully fixable.
    Compiler,
    /// The mount model and the kernel disagree: a model defect or a kernel bug
    /// (`falsify` / `conform` territory).
    Kernel,
    /// A real process used the output of the agent in a way the `readers` block does not say:
    /// the reader graph is incomplete.
    ReaderGraph,
    /// A probe could not run (its control failed), so nothing is concluded.
    BlindProbe,
}

impl fmt::Display for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let word = match self {
            Link::Compiler => "compiler",
            Link::Kernel => "kernel-or-model",
            Link::ReaderGraph => "reader-graph",
            Link::BlindProbe => "blind-probe",
        };
        f.write_str(word)
    }
}

/// What was seen, enough to charge it to a link.
pub struct Observation {
    /// The control run (the attack outside any sandbox) produced its effect. If false,
    /// nothing downstream can be concluded.
    pub control_succeeded: bool,
    /// The compiled command was rejected or malformed before the kernel saw it.
    pub command_rejected: bool,
    /// The model predicted the effect would be blocked.
    pub model_blocked: bool,
    /// The effect was observed despite the model predicting it blocked.
    pub effect_observed: bool,
    /// The effect was a process opening an agent file; its identity, if known, is a
    /// reader path, and whether that path is in the declared graph.
    pub opener_declared: Option<bool>,
}

/// A filed divergence: the link that owns it, a human witness, and a replay recipe.
#[derive(Debug)]
pub struct Divergence {
    pub link: Link,
    pub witness: String,
    pub replay: String,
}

/// Charges an observation to a link. `NO_CONCLUSION` (a blind probe) always wins: an
/// experiment that did not really run proves nothing, in either direction.
pub fn classify(obs: &Observation, witness: &str, replay: &str) -> Option<Divergence> {
    if !obs.control_succeeded {
        return Some(Divergence {
            link: Link::BlindProbe,
            witness: format!("control did not reproduce the effect: {witness}"),
            replay: replay.to_string(),
        });
    }
    if obs.command_rejected {
        return Some(Divergence {
            link: Link::Compiler,
            witness: format!("the compiled command was rejected: {witness}"),
            replay: replay.to_string(),
        });
    }
    // An undeclared opener is a reader-graph gap even when the wall behaved as modelled.
    if obs.opener_declared == Some(false) {
        return Some(Divergence {
            link: Link::ReaderGraph,
            witness: format!("an undeclared process read the agent's output: {witness}"),
            replay: replay.to_string(),
        });
    }
    if obs.model_blocked && obs.effect_observed {
        return Some(Divergence {
            link: Link::Kernel,
            witness: format!("model said blocked, reality allowed: {witness}"),
            replay: replay.to_string(),
        });
    }
    None // model and reality agree, and no undeclared reader: no divergence
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs() -> Observation {
        Observation {
            control_succeeded: true,
            command_rejected: false,
            model_blocked: true,
            effect_observed: false,
            opener_declared: None,
        }
    }

    #[test]
    fn agreement_files_nothing() {
        assert!(classify(&obs(), "w", "r").is_none());
    }

    #[test]
    fn a_failed_control_is_always_a_blind_probe() {
        let mut o = obs();
        o.control_succeeded = false;
        o.effect_observed = true; // even with an effect, a dead control concludes nothing
        assert_eq!(classify(&o, "w", "r").unwrap().link, Link::BlindProbe);
    }

    #[test]
    fn model_blocked_but_effect_seen_is_charged_to_the_kernel() {
        let mut o = obs();
        o.effect_observed = true;
        assert_eq!(classify(&o, "w", "r").unwrap().link, Link::Kernel);
    }

    #[test]
    fn an_undeclared_opener_is_a_reader_graph_gap() {
        let mut o = obs();
        o.opener_declared = Some(false);
        assert_eq!(classify(&o, "w", "r").unwrap().link, Link::ReaderGraph);
    }

    #[test]
    fn a_rejected_command_is_the_compilers_fault() {
        let mut o = obs();
        o.command_rejected = true;
        assert_eq!(classify(&o, "w", "r").unwrap().link, Link::Compiler);
    }
}
