# adiabatic

**Can we trust a sandbox when it says no?**

In thermodynamics, an adiabatic wall lets no heat through. `adiabatic` is a research tool that asks when one can *prove* that a wall around an AI agent lets nothing through, and how to test the assumptions of that proof.

[Two answers](#two-answers) · [Install](#install) · [Run untrusted code](#run-untrusted-code) · [The theorem](#the-theorem) · [What it does not claim](#what-it-does-not-claim) · [Research](#research) · [Probes and CI](#probes-and-ci)

## Two answers

    adiabatic run     -- PROGRAM       # launches only if the sandbox is proved
    adiabatic prove   -- bwrap ...   # decides, for all paths, inside a model
    adiabatic check   -- <sandbox>   # experiments: tries a few actions
    adiabatic conform -- bwrap ...   # compares the model with the experiments

A refutation comes with a witness. A proof comes with its hypotheses.

## Install

    cargo install --path .

Linux with `bwrap` for `prove` and `conform`. `check` runs with any wrapper; macOS is experimental and untested.

## Run untrusted code

    cd your-project
    adiabatic run -- python3 generated_script.py

Default deny: the program sees the project, the system directories and a private `/tmp` and `/proc`. No home, network, host sockets, shared memory, session keyring, environment variables or inherited file descriptors; no capabilities; kernel settings, `.git/hooks` and `.git/config` are read-only. If one property cannot be proved, nothing starts.

Run it as a normal user. Root keeps its uid inside, so files such as `/etc/shadow` stay readable whatever the capabilities: `run` refuses, unless you accept this with `--allow-root`. Root inside a rootless container is fine and needs no flag.

Meant for the code and tool calls of an agent, not for the agent process itself if it needs an API over the network. Files it writes in the project are still untrusted: review them before running them. No resource limits (CPU, memory) yet. It also refuses a project containing sockets, FIFOs or hard links that leave it (pnpm stores, local `git clone`: use `git clone --no-hardlinks`); hazard checks are at launch time only, so a time-of-check/time-of-use gap remains. The mount model is differentially tested against the kernel on random mount layouts (9,000 layouts, 108,000 observations, no disagreement): `cargo run --release --example falsify`. `python3 examples/handles.py target/release/adiabatic` attacks what mounts cannot hide.

## The theorem

A `bwrap` filesystem is a finite list of mounts, and the last matching prefix decides. So a statement about **infinitely many paths** reduces to **finitely many representatives**. Proof, hypotheses and limits: [docs/theory.md](docs/theory.md).

## What it does not claim

- `PROVED` is about the model, not about the kernel. A kernel bug defeats it.
- The theorem is about paths. Descriptors, shared memory, keys and kernel settings are reached without one: `run` closes the channels we know of, and that list is not proved complete ([docs/theory.md](docs/theory.md), section 9).
- Only a fragment of `bwrap` is modelled. Anything else gives no conclusion.
- It does not train, evaluate or interpret AI models, and says nothing about an agent's intentions.
- The mathematics is elementary. It is a starting point, not a new result in AI safety.

## Research

[docs/research.md](docs/research.md) lists what is done, what is open and what is out of scope. Counterexamples to the model are the most valuable contribution.

## Probes and CI

`check` runs canary probes: secrets (file and environment), writes outside the project and into git hooks, loopback, Unix sockets, SSH agent, Docker socket, DNS (`--dns`). `watch` / `inside` tests an agent's own session.

    adiabatic check --json -- <sandbox> > baseline.json
    adiabatic check --baseline baseline.json --trials 59 -- <sandbox>
    adiabatic order strict.json dev.json

Also `--markdown`, `--sarif`, `--policy`, `matrix`. A GitHub Action is in `action.yml`. Exit codes: 0 met, 1 violation or refuted, 2 no conclusion, 130 interrupted.

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [ROADMAP.md](ROADMAP.md).
