# ADR 0002 — Reader-graph theory and end-to-end attestation

Status: accepted; revised in 0.16.0. Revocation is a library function, not yet in the language. This record states
the theory beyond a simple `Auth*` graph and the attestation chain that surrounds it.

## Context

`Auth*` over a single-edge graph (ADR 0001) catches the basic downstream leak, but a
frontier deployment is a *swarm*: sub-agents write for each other, CI runs what they
write, gates demand co-signatures, rights are revoked, and outputs have finite capacity.
Four extensions were needed, each staying inside a decidable fragment, each with the
attack that motivates it and the countermeasure.

## 1. Influence is a least fixpoint

```
influenced(0)   = trees the agent writes
influenced(n+1) = influenced(n) + writes(D) for each reader in D that reads influenced(n)
```

A reader lends its authority if it executes what it reads, or if it is a person. But its
*writes* are influenced in every case: **copying is enough**. Until 0.16 an inert reader
stopped the chain, so a job copying the agent's output into a deployment directory was
missed. The operator is monotone on a finite set, so the fixpoint is reached in at most as
many passes as there are readers. Tested against an independent enumeration of chains on
3000 random graphs.

## 2. Several trees: any, or all

`reads "a", "b"`: one influenced tree is enough. `reads_all "a", "b"`: every tree is
required, which expresses a two-person rule. Until 0.16 the comma meant *all*, the
dangerous reading of an ordinary list.

- **Hypothesis:** the gate really checks the second tree.
- **Attack:** a gate that never looks at the approval.
- **Countermeasure:** `observe` refutes `reads_all` when a tree was not consulted.

## 3. Declassification

What a reader marked `declassify` writes no longer carries the agent's influence.

- **Hypothesis:** the step really cleans. That is a judgement on content, which no general
  procedure can make (Rice). The word records trust; nothing checks it.
- **Attack:** a sanitiser that lets one thing through.
- **Countermeasure:** keep such steps few, small and named. `policy-gate` fails when a
  pull request adds the word.

## 4. Revocation

Revoking a reader does not recall what was written while it was active, so influence is
carried from one period to the next. `reach_over_time` computes this for a fixed number of
periods. It is a library function, not yet in the language. With creation of subjects and
general rules on rights, safety is undecidable (Harrison, Ruzzo and Ullman, 1976).

## 5. Output capacity by min-cut

Information is not additive: `A = K`, `B = S ⊕ K` give `I(S;A)=I(S;B)=0` but
`I(S;(A,B))=H(S)`. The right bound is a **cut**, not a sum. `min_cut_bits` (Edmonds–Karp)
reports the max-flow = min-cut from `agent` to `world` over declared channels.

- **Attack on the naive version:** sum the per-channel bits and a funnel through a 1-bit
  gate looks like 8 bits. The cut is 1. 
- **Two hypotheses it cannot shed, and a third:** nothing enforces the declared
  capacities; the bound counts bits, not
  their acceptability (one bit can say "deploy"); and it covers only *declared* channels —
  timing, file sizes and exit codes are covert channels that must be declared to be
  counted. So capacity is necessary, never sufficient.

## 6. Where the proof ends

| Link | Tested by |
|---|---|
| policy to command | the policy is proved on the compiled command |
| command to kernel | `conform`, `examples/falsify.rs`, `examples/handles.py` |
| declared to real readers | `observe` ([ADR 0003](adr-0003-observation.md)) |

Each divergence is charged to one link (`src/attest.rs`).

## Composition
See [ADR 0001](adr-0001-adia.md), "Comparing policies".

## Decidability summary

Decidable and built: the fixpoint closure, conjunction, declassification, bounded-epoch
revocation, min-cut, the algebra. Undecidable or out of scope, reported honestly:
unbounded revocation (HRU), content benignity (Rice), covert channels, and the acceptability
of a gate's individual values.
