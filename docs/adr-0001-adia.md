# ADR 0001 — The `.adia` policy language and the reader graph

Status: accepted, partially implemented (0.14.0). This record states the decisions, the
grammar and semantics, the verdict matrix, and exactly what is built versus designed.

## Context

Two earlier results forced a change of unit.

1. **The wall is not the whole story.** An artifact an agent writes can cross a proved
   sandbox (`SANDBOX_PROVED`, every probe in `conform` agreeing) and then be run by a
   later reader — CI, a maintainer, another agent — with that reader's higher authority.
   A concrete `test_app.py` that copies a secret only when run *outside* the sandbox
   demonstrates it: the agent session is clean, the human's test run is not. The unit of
   analysis is therefore the pair **(execution wall, reader graph)**, not the wall alone.

2. **Information does not add like heat.** With `A = K` and `B = S ⊕ K` for a uniform
   independent `K`, `I(S;A) = I(S;B) = 0` but `I(S;(A,B)) = H(S)`. Per-channel additive
   metrics are wrong. The right notions are **non-amplification of authority**
   (`Auth*(agent) = Auth(agent)`), **joint output capacity** (a min-cut bound on total
   bits), and **acceptability of every value** a bounded output gate can take.

The decidable core is a finite reachability computation on a graph of domains; the
undecidable parts are judging an artifact benign (Rice) and creating domains without
bound (Harrison–Ruzzo–Ullman). The language is built to stay on the decidable side.

## Decision 1 — a declarative, non-Turing-complete language

`.adia` has declarations only: no loops, no variables, no expressions. This is the whole
point. A Turing-complete policy language would make `prove` undecidable by Rice. With
only declarations, compile, prove, refine and diff are each finite.

### Grammar (EBNF)

```text
policy      = "policy" string "{" item* "}" ;
item        = filesystem | "network" netval | "ipc" ipcval
            | limits | domains | readers | "assert" assertion ;
filesystem  = "filesystem" "{" fsrule* "}" ;
fsrule      = ("read_only" | "cow_write" | "deny") string { "," string } ;
netval      = "none" | "loopback" | "full" ;
ipcval      = "none" | "host" ;
limits      = "limits" "{" ( limitkey number )* "}" ;
limitkey    = "max_output_bytes" | "max_pids" | "max_cpu_seconds" | "max_memory_bytes" ;
domains     = "domains" "{" domain* "}" ;
domain      = "domain" ident "{" [ "authority" ":" authval ] "}" ;
authval     = "inert" | "read_data" | "run_code" | "unbounded" ;
readers     = "readers" "{" reader* "}" ;
reader      = "reader" ident "in" ident "reads" string "interprets" ("inert"|"executable") ;
assertion   = ident "(" [ string | ident | number ] ")" ;
```

Numbers take a size suffix `KB`/`MB`/`GB`. Comments are `//` to end of line.

## Decision 2 — denotational meaning

A policy denotes a pair (capabilities, reader graph).

**Capabilities** are the effects the wall permits: the set of writable path prefixes, the
set of readable prefixes, whether the network and host IPC are reachable, and the
greatest authority any declared reader holds. This summary is what refinement compares.

**Reader graph.** Domains are nodes with an authority from the total order

```
inert < read_data < run_code < unbounded.
```

There is an edge agent → reader when the reader consumes a path the agent can write (a
`cow_write` prefix) and either executes it or is itself unbounded (free text is a program
for a person). `Auth*(agent)` is the join of authorities reachable from the agent.

```
no_amplification(agent)  ⟺  Auth*(agent) = Auth(agent).
```

The agent's own authority outside its wall is `inert`, so any reachable executing or
unbounded reader breaks non-amplification. This is a linear-time reachability check.

**Joint output capacity** (min-cut) is specified but not yet computed; see the blind-spot
audit. `max_output_bytes` is declared and carried into reports, not yet enforced.

## Decision 3 — the verdict matrix

Two axes, reported separately, never collapsed into a single dishonest `PROVED`.

| Wall | Readers | Verdict printed | exit |
|---|---|---|---|
| proved | no reachable reader above agent | `SANDBOX_PROVED` + `READERS_CLOSED` | 0 |
| proved | executing reader, `no_amplification` asserted | `REFUTED` (witness reader) | 1 |
| proved | executing reader, not asserted | `SANDBOX_PROVED` + `READER_AMPLIFIES` | 0 |
| proved | unbounded reader | `SANDBOX_PROVED` + `READER_UNBOUNDED` | 2 |
| property fails | — | `REFUTED` (witness path) | 1 |
| outside the model | — | `NO_CONCLUSION` (reason) | 2 |

A global `PROVED` is never emitted while an unbounded reader is reachable. That honesty is
the whole reason the reader axis exists.

## Decision 4 — compilation targets

The primary target is `bwrap` on Linux. The compiler emits the same hardening tail the
hand-built launcher uses (`--unshare-net/pid/ipc/user`, `--cap-drop ALL`, read-only
`/proc/sys`, `--clearenv`, a private `/proc`, `/dev`, `/tmp`), then the policy's mounts.
`network full` and `ipc host` only *relax*, with a note. `deny` globs the mount model
cannot express are recorded as launch-time hazards, not statically proved. Landlock,
seccomp, overlayfs and macOS Seatbelt are interface stubs only (designed, not built).

## Decision 5 — policy algebra

Refinement `implies(a, b)` holds when `a`'s writable and readable prefixes are each
covered by `b`'s, `a` reaches the network/host-IPC only if `b` does, and `a`'s top reader
authority is ≤ `b`'s. It is a preorder (reflexive, transitive). `diff` renders the
asymmetric difference. This blocks a pull request that silently widens a sandbox.

`merge` (conservative intersection with a lost-invariant diagnostic) is specified but not
yet implemented.

## Module layout (Rust)

```
src/readers.rs   Authority lattice, Domain, Reader, Closure, close()  — the Auth* core
src/lang.rs      lexer, parser, type-check, compile(), capabilities/implies/diff  — the DSL
src/verdict.rs   prove_policy(), run_policy(), the verdict matrix and rendering
src/model.rs     the bwrap mount model, wall findings, launch() with fd/keyring sealing + rlimits
```

`readers.rs` has no dependency on `lang` or `model`; `lang` depends only on `readers`;
`verdict` ties the three together. The proof kernel (`readers::close`, `model::findings`)
is small and separately testable.

## Built vs designed (0.14.0)

Built and tested: the language (lexer/parser/type-check), compilation to `bwrap`, the
reader closure and the four-verdict matrix, `compile` / `prove-policy` / `run-policy` /
`policy-diff` / `policy-implies`, and CPU and memory limits via `setrlimit`.

Designed, not built (see `docs/blind-spots.md`): reader-conformance (observing which host
processes actually open the agent's files), min-cut output-capacity bounds, `merge`,
envelope-attestation certificates (ACP), speculative copy-on-write promotion, TOCTOU
narrowing, and the non-`bwrap` back ends. None of these are claimed to work.
