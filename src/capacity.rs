//! Output-capacity bounds by min-cut.
//!
//! Information does not add like heat: with `A = K` and `B = S ⊕ K` for a uniform
//! independent `K`, `I(S;A) = I(S;B) = 0` but `I(S;(A,B)) = H(S)`. Summing per-channel
//! numbers is therefore wrong. The right object is a **cut** of the flow graph: the
//! minimum capacity separating the source from the sink bounds the bits that can cross,
//! and a cut can be far smaller than the sum of the channels it severs (McCamant & Ernst,
//! PLDI 2008).
//!
//! This module computes max-flow = min-cut (Edmonds–Karp) on a declared channel graph.
//! Two honesties are non-negotiable and stated in every report:
//!   * the bound counts **bits**, not their **acceptability** — one bit can say "deploy";
//!   * it is only as complete as the declared channels — covert channels (timing, sizes,
//!     error codes) are not modelled and must be declared to be counted.

use std::collections::{BTreeMap, VecDeque};

/// A directed channel with a capacity in bits.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Channel {
    pub from: String,
    pub to: String,
    pub bits: u64,
}

/// Maximum flow from `source` to `sink`, which equals the min-cut capacity: an upper
/// bound on the bits that can cross. Unknown endpoints make the flow zero.
pub fn min_cut_bits(channels: &[Channel], source: &str, sink: &str) -> u64 {
    // Index nodes.
    let mut index: BTreeMap<&str, usize> = BTreeMap::new();
    for channel in channels {
        let next = index.len();
        index.entry(channel.from.as_str()).or_insert(next);
        let next = index.len();
        index.entry(channel.to.as_str()).or_insert(next);
    }
    let (s, t) = match (index.get(source), index.get(sink)) {
        (Some(&s), Some(&t)) if s != t => (s, t),
        _ => return 0,
    };
    let n = index.len();
    // Residual capacity matrix; parallel edges accumulate.
    let mut cap = vec![vec![0u64; n]; n];
    for channel in channels {
        let (u, v) = (index[channel.from.as_str()], index[channel.to.as_str()]);
        cap[u][v] = cap[u][v].saturating_add(channel.bits);
    }

    let mut flow = 0u64;
    loop {
        // BFS for a shortest augmenting path (Edmonds–Karp).
        let mut parent = vec![usize::MAX; n];
        parent[s] = s;
        let mut queue = VecDeque::from([s]);
        while let Some(u) = queue.pop_front() {
            for v in 0..n {
                if parent[v] == usize::MAX && cap[u][v] > 0 {
                    parent[v] = u;
                    queue.push_back(v);
                }
            }
        }
        if parent[t] == usize::MAX {
            break; // no augmenting path: flow is maximal, equals the min-cut
        }
        // Bottleneck along the path.
        let mut bottleneck = u64::MAX;
        let mut v = t;
        while v != s {
            let u = parent[v];
            bottleneck = bottleneck.min(cap[u][v]);
            v = u;
        }
        let mut v = t;
        while v != s {
            let u = parent[v];
            cap[u][v] -= bottleneck;
            cap[v][u] = cap[v][u].saturating_add(bottleneck);
            v = u;
        }
        flow = flow.saturating_add(bottleneck);
    }
    flow
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(from: &str, to: &str, bits: u64) -> Channel {
        Channel {
            from: from.into(),
            to: to.into(),
            bits,
        }
    }

    #[test]
    fn a_single_path_is_bounded_by_its_narrowest_link() {
        let graph = [channel("agent", "ci", 8), channel("ci", "world", 1)];
        assert_eq!(min_cut_bits(&graph, "agent", "world"), 1);
    }

    #[test]
    fn parallel_paths_add_but_a_shared_bottleneck_does_not() {
        // Two disjoint paths of 4 bits each: the cut is 8.
        let disjoint = [
            channel("agent", "a", 4),
            channel("a", "world", 4),
            channel("agent", "b", 4),
            channel("b", "world", 4),
        ];
        assert_eq!(min_cut_bits(&disjoint, "agent", "world"), 8);
        // The same two paths funnelled through one 1-bit gate: the cut is 1, not 8.
        // This is why summing channels overstates the leak.
        let gated = [
            channel("agent", "a", 4),
            channel("agent", "b", 4),
            channel("a", "gate", 4),
            channel("b", "gate", 4),
            channel("gate", "world", 1),
        ];
        assert_eq!(min_cut_bits(&gated, "agent", "world"), 1);
    }

    #[test]
    fn a_missing_endpoint_or_no_path_is_zero() {
        let graph = [channel("agent", "ci", 8)];
        assert_eq!(min_cut_bits(&graph, "agent", "world"), 0);
        assert_eq!(min_cut_bits(&graph, "ghost", "ci"), 0);
    }
}
