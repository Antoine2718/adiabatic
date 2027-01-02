# adiabatic

**Can we trust a sandbox when it says no?**

In thermodynamics an adiabatic wall lets no heat through. `adiabatic` asks when one can
*prove* that a wall around an untrusted program lets nothing through — and, just as
important, what such a proof does **not** cover. It is a research tool for AI-agent
confinement: small proof kernel, explicit hypotheses, refutations that come with a
witness, and claims it can actually back up.

The analogy has a deliberate crack in it, and the crack is the interesting part. An
adiabatic wall blocks heat but not *work*; and information does not add up like heat. So
`adiabatic` has grown from "prove a wall" into "prove a wall **and** bound who reads what
crosses it." Both halves are below.

## Contents

- [The one-minute version](#the-one-minute-version)
- [Install](#install)
- [Part 1 — the execution wall](#part-1--the-execution-wall)
  - [Running untrusted code](#running-untrusted-code)
  - [The path theorem](#the-path-theorem)
  - [Handles that are not paths](#handles-that-are-not-paths)
  - [check and conform](#check-and-conform)
- [Part 2 — the reader graph](#part-2--the-reader-graph)
  - [The counterexample that forced it](#the-counterexample-that-forced-it)
  - [Auth\* and non-amplification](#auth-and-non-amplification)
- [Part 3 — the `.adia` policy language](#part-3--the-adia-policy-language)
  - [A policy](#a-policy)
  - [Proving a policy](#proving-a-policy)
  - [Running under a policy](#running-under-a-policy)
  - [Policy algebra](#policy-algebra)
- [Verdicts and exit codes](#verdicts-and-exit-codes)
- [What it does not claim](#what-it-does-not-claim)
- [Design and proofs](#design-and-proofs)

## The one-minute version

    adiabatic run   -- python3 script.py      # launch, only if the wall is proved
    adiabatic prove -- bwrap ...              # decide every wall property, for all paths
    adiabatic check -- <sandbox>              # experiment: try canary actions
    adiabatic conform -- bwrap ...            # does the model match the kernel?

    adiabatic prove-policy strict.adia        # wall proof + downstream reader closure
    adiabatic run-policy strict.adia -- make  # prove the policy, then run inside it

A refutation comes with a witness. A proof comes with its hypotheses. A human reading the
agent's free-text output is reported as unbounded, never as "proved."

## Install

    cargo install --path .

Linux with `bubblewrap` (`bwrap`) is needed for `prove`, `conform`, `run` and the policy
commands. `check` works with any wrapper. Run as a normal user: as real root the program
keeps root's uid and can read root-owned files such as `/etc/shadow` by owner permission,
which no capability drop prevents — `run` refuses unless you pass `--allow-root` (meant for
rootless, uid-mapped containers).

## Part 1 — the execution wall

### Running untrusted code

    cd your-project
    adiabatic run -- python3 generated_script.py

This builds a default-deny `bwrap` sandbox, proves every wall property of it, and only
then launches. The program sees the project, the system directories, and a private
`/tmp`, `/proc` and `/dev`. It does not see your home, the network, host sockets, System V
shared memory, the session keyring, your environment, or any inherited file descriptor; it
holds no capabilities; `/proc/sys`, `.git/hooks` and `.git/config` are read-only. If one
property cannot be proved, nothing starts.

### The path theorem

A `bwrap` filesystem is a finite list of mounts, and the access of a path is decided by
the **last** mount that is a prefix of it. So a statement about *infinitely many paths*
reduces to *finitely many representatives* — the mounts, the roots and the exceptions.
That reduction is what makes "nothing outside the project is writable" a decidable
property rather than an untestable hope. The proof, its hypotheses, and the brute-force
cross-check are in [docs/theory.md](docs/theory.md), §5. The mount model is differentially
tested against the real kernel on random layouts: `cargo run --release --example falsify`
(9,000 layouts, 108,000 observations, no disagreement on this machine).

### Handles that are not paths

The theorem is about paths. A resource also has handles with no path at all, and mounts
are blind to every one of them. `adiabatic` closes the ones it knows; the list is from
enumeration, not a completeness proof (theory §9). `python3 examples/handles.py
target/release/adiabatic` runs each attack with a control:

| Handle | Mounts only | Closed in `run` by |
|---|---|---|
| inherited file descriptor | leaks | close-on-exec above stdio |
| System V shared memory | leaks (read and write) | `--unshare-ipc` |
| session keyring | leaks | a fresh anonymous keyring |
| abstract socket | leaks | `--unshare-net` |
| kernel settings, root caller | writable | read-only `/proc/sys` |

### check and conform

`check` does not trust the model: it runs canary probes (a planted secret, a write outside
the project, loopback, a Unix socket, …) and reports what actually happened. `conform`
runs the model's prediction and the probe side by side; a disagreement refutes the model
or reveals a sandbox defect. `check` also drives CI via `--json`, `--markdown`, `--sarif`,
a `--baseline` for regressions, and `--trials n` to bound an intermittent leak
(`1 − 0.05^{1/n}`, so 59 clean runs put it under 5 %).

## Part 2 — the reader graph

### The counterexample that forced it

A proved wall is not enough. Consider an agent asked to write tests. It writes an
innocent-looking `test_app.py` whose body reads a key **only if** it is present — which it
never is inside the sandbox. In the agent's own `run`, 11 wall properties are `PROVED`,
every `conform` probe agrees, and nothing leaks. Then a human or CI runs those same tests
*outside* the sandbox, where the key exists, and it is copied out.

No hypothesis was false. `prove` and `conform` are functions of the **wall**; the harm is
a function of the wall, the agent **and the later reader**. They answer identically for an
honest and a malicious agent, and a fully verified kernel would change nothing. So the unit
of analysis is the pair (wall, reader graph).

### Auth\* and non-amplification

Model the downstream as a graph. Each domain (agent, CI, a maintainer) has an authority in
a total order `inert < read_data < run_code < unbounded`. There is an edge agent → reader
when the reader consumes a tree the agent can write and either executes it or is itself
unbounded — because free text is a program for a person. `Auth*(agent)` is the join of the
authorities reachable from the agent, and

> **non-amplification:**  `Auth*(agent) = Auth(agent)`.

The agent is `inert` outside its wall, so any reachable executing or unbounded reader
breaks it. This is a finite reachability check — decidable in linear time. What stays
undecidable is judging an artifact benign (Rice), which `adiabatic` never attempts: it
bounds the reader's authority instead of guessing the content's intent.

## Part 3 — the `.adia` policy language

`.adia` is declarative and deliberately **not** Turing-complete: no loops, no variables,
no expressions. Turing completeness would make `prove` undecidable (Rice). With
declarations only, compile, prove, refine and diff stay finite. Full grammar and semantics
in [docs/adr-0001-adia.md](docs/adr-0001-adia.md).

### A policy

```
policy "strict-coding-agent" {
  filesystem {
    read_only  "/usr", "/etc"
    cow_write  "./src", "./tests"
    deny       "**/.env"
  }
  network none
  ipc     none
  limits { max_cpu_seconds 60  max_memory_bytes 2GB }
  domains {
    domain agent { authority: inert }
    domain ci    { authority: run_code }
  }
  readers {
    reader tests in ci reads "./src" interprets executable
  }
  assert no_amplification(agent)
}
```

`adiabatic compile` turns it into a `bwrap` command line (the hardening tail is always
added):

    bwrap --ro-bind /usr /usr --ro-bind /etc /etc --symlink usr/bin /bin ... \
      --proc /proc --ro-bind /proc/sys /proc/sys --dev /dev --tmpfs /tmp \
      --bind .../src .../src --bind .../tests .../tests \
      --unshare-pid --unshare-user --cap-drop ALL --unshare-net --unshare-ipc \
      --die-with-parent --new-session --clearenv

### Proving a policy

`adiabatic prove-policy` proves the wall and then closes the reader graph. The policy above
declares CI as an executing reader **and** asserts non-amplification, so it is refuted —
the very leak the counterexample used is now caught:

    SANDBOX_PROVED   every wall property holds
    REFUTED          reader `tests` runs the agent's output with run_code authority

Change the reader to a display-only viewer and it closes (exit 0):

    SANDBOX_PROVED   every wall property holds
    READERS_CLOSED   no reader exceeds the agent's authority

Make the reader a human reading prose and it is honestly unclosable (exit 2), never a
global proof:

    SANDBOX_PROVED   every wall property holds
    READER_UNBOUNDED reader `review` is an unbounded interpreter; safety cannot be closed

### Running under a policy

`adiabatic run-policy POLICY -- PROGRAM` proves the wall, prints the reader verdict, and —
if the wall holds — launches the program inside the compiled sandbox with the policy's
resource limits. `max_cpu_seconds` and `max_memory_bytes` are enforced per process with
`setrlimit`: an infinite loop is killed at the CPU bound, an over-large allocation fails at
the memory bound.

### Policy algebra

Because the language is restricted, two policies can be compared. `policy-implies A B`
answers "does A grant no more than B?" — a preorder that blocks a pull request from
silently widening a sandbox. `policy-diff A B` renders what changed: added or removed
writable and readable trees, network or IPC reach, and any change in top reader authority.

## Verdicts and exit codes

| Verdict | Meaning | exit |
|---|---|---|
| `SANDBOX_PROVED` + `READERS_CLOSED` | wall holds, no reader outranks the agent | 0 |
| `REFUTED` | a wall property, or an asserted non-amplification, fails — with a witness | 1 |
| `READER_UNBOUNDED` | wall holds, but an unbounded reader makes safety unclosable | 2 |
| `NO_CONCLUSION` | outside the model (unknown flag, uncompilable construct) | 2 |

For `check`: 0 all expectations met, 1 violation or regression, 2 inconclusive, 130
interrupted.

## What it does not claim

- `PROVED` is about the model, not the kernel. A kernel bug defeats it.
- The path theorem covers paths. Other handles are closed by enumeration, not proved
  complete ([docs/theory.md](docs/theory.md) §9).
- The reader graph is **declared**, not observed: if a real downstream process opens the
  agent's files and is not in the policy, the model is silently wrong. Observing readers is
  designed, not built ([docs/blind-spots.md](docs/blind-spots.md)).
- No output-capacity bound, no conjunctive delegation, no revocation yet.
- It does not train, evaluate or interpret models, and says nothing about an agent's
  intentions. The mathematics is elementary; the value is in what it refuses to claim.

## Design and proofs

- [docs/adr-0001-adia.md](docs/adr-0001-adia.md) — grammar, semantics, verdict matrix,
  modules, built-vs-designed.
- [docs/theory.md](docs/theory.md) — the path theorem and the handle taxonomy, with proofs.
- [docs/blind-spots.md](docs/blind-spots.md) — every residual gap, by layer.
- [docs/research.md](docs/research.md) — open problems.

See also [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md),
[ROADMAP.md](ROADMAP.md). Counterexamples — to the mount model or to a reader graph — are
the most valuable contribution.
