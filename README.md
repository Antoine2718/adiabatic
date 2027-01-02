# adiabatic

**Let an AI agent work on your code without giving it your machine, and know who runs what
it wrote.**

A sandbox answers one question: what can the agent touch *now*? It says nothing about
*later*, when you run the tests the agent has just written, outside the sandbox, with all
your rights. `adiabatic` handles both:

- **the wall:** it launches the agent's program only if the sandbox is proved to hide your
  home, network and secrets, for every path;
- **the readers:** it traces the commands that use the agent's files, and tells you when
  one of them gives the agent more rights than you thought.

[Five minutes](#five-minutes) · [Reading the verdicts](#reading-the-verdicts) ·
[Writing a policy](#writing-a-policy) · [In CI](#in-continuous-integration) ·
[How it works](#how-it-works) · [Limits](#limits) · [Learn more](#learn-more)

## Five minutes

You need Linux, `bubblewrap`, `strace` and Rust.

    sudo apt install bubblewrap strace
    cargo install --git https://github.com/Antoine2718/adiabatic
    adiabatic doctor        # checks the machine, and says how to fix what is missing

**1. Show it how you use the code.** In your project:

    adiabatic learn -- make test

Your command runs as usual. `adiabatic` watches which files it uses and drafts
`agent.adia`, a short policy that you can read and edit. By default the draft lets the
agent change the whole project; `learn --agent-writes ./src -- make test` restricts it.

**2. Ask what is safe.**

    $ adiabatic prove-policy agent.adia
    SANDBOX_PROVED    13 properties, for every path
    REFUTED           agent -> ./ -> make, with run_code authority
    note              1 file(s) match a deny pattern and are hidden
    next              run `make` inside `adiabatic run-policy`, then give its domain `authority: inert`

The wall is fine. The problem is the next step: `make` runs the agent's files with your
rights.

**3. Run the agent's program behind the wall.**

    adiabatic run-policy agent.adia -- python3 generated.py

**4. Close the gap, and check that it is closed.** Run the tests behind the same wall, and
say so in the policy (`authority: inert`). Then compare the claim with reality:

    $ adiabatic observe agent.adia -- make test
    DIVERGES
      [reader-graph] domain `make_rights` is declared inert, but make uses as code ./Makefile
      outside any sandbox, with your full rights

    $ adiabatic observe agent.adia -- adiabatic run-policy agent.adia -- make test
    CONFORMS

Same policy, two habits: only one matches what was declared.

## Reading the verdicts

| You see | It means | Exit |
|---|---|---|
| `SANDBOX_PROVED` | the program cannot reach outside the wall, in the model | |
| `READERS_CLOSED` | no declared reader gives the agent more rights | 0 |
| `REFUTED` | something is false; the path or chain is printed | 1 |
| `READER_AMPLIFIES` | same, but the policy does not assert `no_amplification(agent)` | 0 |
| `READERS_UNKNOWN` | the policy does not say who uses a directory | 2 |
| `READER_UNBOUNDED` | a person reads freely: no proof covers that | 2 |
| `CONFORMS` / `DIVERGES` | this run agrees with the policy, or contradicts it | 0 / 1 |
| `NO_CONCLUSION` | it could not decide, and says why | 2 |

`run` and `run-policy` return the exit code of your program.

**`CONFORMS` is not a proof.** One run can show that a declaration is wrong. It cannot show
that nobody else reads the files.

## Writing a policy

```
policy "agent and ci" {
  filesystem {
    read_only "./"                     // the agent sees the project
    write     "./src", "./tests"       // and changes only this, for real
    deny      "**/.env"                // never these, wherever they are
  }
  network none
  limits { max_cpu_seconds 600 max_memory_bytes 4GB }   // for each process
  domains {
    domain agent { authority: inert }
    domain ci    { authority: run_code }
  }
  readers {
    reader tests in ci reads "./src", "./tests" interprets executable
  }
  assert no_amplification(agent)
}
```

- Anything you do not list is hidden. The most specific rule wins, in any order.
- **A word that cannot be enforced is an error**, with its line number. None is ignored.
- `authority` is what a reader can do: `inert` (nothing more than the agent), `read_data`,
  `run_code`, `unbounded` (a person).
- `reads "a", "b"` means any of them. `reads_all "a", "b"` means all are required, for a
  two-person rule.
- `writes "./dist"` in a domain says where a reader puts its results: influence goes on.
- `unread "./tmp"` claims that nobody uses a directory. `observe` can refute it.
- `env PATH "~/.cargo/bin:/usr/bin"` sets a variable inside. Yours are never passed on.
- `.git` and the policy file are always read-only for the agent.

Five commented examples are in [`examples/policies`](examples/policies).

## In continuous integration

`policy-gate` fails when a pull request lets the agent do more, **or promises less**:

    $ adiabatic policy-gate main.adia agent.adia
    GATE FAILED  agent.adia needs a human decision:
      deny "**/.env" removed
      reader t is no longer declared
      assert no_amplification(agent) removed

A typical job:

    - run: git show origin/main:agent.adia > /tmp/main.adia
    - run: adiabatic policy-gate /tmp/main.adia agent.adia
    - run: adiabatic prove-policy agent.adia
    - run: adiabatic observe agent.adia --json observed.json -- adiabatic run-policy agent.adia -- make test

On Ubuntu runners, `bwrap` first needs
`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.

## How it works

**The wall.** A policy compiles to a `bwrap` command. In it, the last mount above a path
decides the access. So a statement about infinitely many paths reduces to finitely many
representatives, which are all checked. The compiler is not trusted: the proof is made on
the command it produced, and that same command is launched. Descriptors, shared memory,
keyrings and kernel settings have no path, and are closed separately.

**The readers.** The agent's influence starts from what it writes, and spreads to whatever
a reader writes after reading it. The set of reached readers is a least fixpoint on a
finite graph. The agent gains nothing if none of them has more authority than it has.
Whether a given file is *harmless* is undecidable, so `adiabatic` bounds the rights of
whoever runs it instead.

**The sensor.** `observe` runs your command under `strace`, which needs no privilege. It
sees every child process, including files that were looked for and missing, since the agent
could create them. It makes commands slower: 0.42 s became 1.18 s on one build.

**Testing the tool itself.** Random mount layouts against the real kernel
(108,000 observations, no disagreement), random known accesses against the sensor (3,389,
none missed), and attacks through resources that have no path:

    cargo run --release --example falsify
    python3 examples/falsify_sensor.py target/release/adiabatic
    python3 examples/handles.py target/release/adiabatic

## Limits

- The proof is about a model. A flaw in the kernel or in `bwrap` defeats it.
- The agent's writes reach your real files at once: commit first, and review the diff.
- `observe` does not follow daemons such as Docker, and does not see people or editors.
- It does not read, evaluate or trust the model's intentions.
- Linux only. The GitHub workflows, the musl build and the macOS build of `check` have not
  been run yet.

The full list is in [docs/blind-spots.md](docs/blind-spots.md).

## Learn more

- [The language](docs/adr-0001-adia.md), [the reader graph](docs/adr-0002-reader-theory.md),
  [the sensor](docs/adr-0003-observation.md)
- [Theory and proofs](docs/theory.md), [open problems](docs/research.md)
- Without a policy: `adiabatic run`, `prove`, `conform` and `check` test any sandbox
  command. See `adiabatic --help`.
- [Contributing](CONTRIBUTING.md), [security](SECURITY.md), [roadmap](ROADMAP.md)

The most useful contribution is a counterexample: a path the wall lets through, or a file
the sensor misses.
