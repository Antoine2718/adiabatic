# skulker
**Can we trust a sandbox when it says no?** 

An (very old, v0.9) example of use :

![Skulker running a Linux sandbox security audit with Bubblewrap, showing allowed, blocked and failed security checks](docs/example.JPG)

A Rust CLI that audits filesystem, network and IPC isolation for AI coding agents, turning local containment assumptions into reproducible, CI-ready evidence, with SARIF and JSON reports.

You pass `--unshare-net`. Can a process inside still talk to your SSH agent? It can, if the socket file is still visible. Nothing fails and nothing warns: the sandbox just does less than you thought. `skulker` turns such assumptions into experiments, and says what each result does and does not prove.

**Contents:** [Installation](#installation) · [Motivation](#motivation) · [The mathematics](#the-mathematics) · [Quick start](#quick-start) · [Example report](#example-report) · [Probes](#probes) · [Policy, baselines and formats](#policy-baselines-and-formats) · [GitHub Action](#github-action) · [On a Mac](#macos-experimental) · [Tested with](#tested-with) · [Limits](#limits) · [Contributing](#contributing)

## Installation

Building from source requires a Rust toolchain (`cargo`). `skulker` tests the sandbox you give it, for example `bwrap` on Linux, or `sandbox-exec` on a Mac (experimental, see [macOS](#macos-experimental)).

Prebuilt binaries, available from the first release: [Linux x86_64](https://github.com/Antoine2718/skulker/releases/latest/download/skulker-linux-x86_64.tar.gz) · [macOS universal](https://github.com/Antoine2718/skulker/releases/latest/download/skulker-macos-universal.tar.gz)

Build and install from source:

```bash
git clone https://github.com/Antoine2718/skulker
cd skulker
cargo install --path .
```

Verify the installation:

```bash
skulker --version
```

## Motivation

A sandbox that is assumed to work and one that has been checked look the same until something leaks. `skulker` addresses a narrow, practical problem on workstations and in CI: **verifying that local containment actually enforces the isolation we think we configured.**

Rather than treating sandboxing (`bubblewrap`, `sandbox-exec`, containers) as a binary guarantee, `skulker` empirically probes the concrete escape vectors that affect local coding agents:
- **Credential & state leakage:** Inherited environment variables (`read-env-secret`) and host dotfiles (`read-home-secret`).
- **Filesystem & supply-chain persistence:** Unauthorized writes outside the workspace (`write-outside`) or into repository hooks (`write-git-hook`).
- **Network & IPC bridging:** Loopback services (`reach-host-loopback`), DNS resolution (`resolve-dns`), and local sockets (`reach-unix-socket`, `reach-ssh-agent`, `reach-docker-socket`) that often remain reachable even when network namespaces are unshared.

`skulker` does not prove a sandbox is unbreakable—only that basic, well-known isolation boundaries are not left open by misconfiguration.

## The mathematics

A sandbox is safe when **no** forbidden action succeeds. A probe tries **one**. Everything follows from that gap.

| Idea | In the tool |
|---|---|
| A witness refutes safety; no finite test set proves it | `ALLOWED` is evidence, `BLOCKED` covers one action |
| A random 128-bit canary cannot come back by chance | read probes |
| $n$ clean runs bound a flaky leak by $1 - 0.05^{1/n}$ | `--trials n` |
| Sandboxes are partially ordered, not scored | `skulker order` |

Statements, proofs, assumptions and open questions: [docs/theory.md](docs/theory.md). One of them: *if sandbox policies have a known structure, when does a finite set of probes become complete?*

## Quick start

    skulker check -- <your sandbox command>   # test a sandbox
    skulker watch                             # then ask your agent to run: skulker inside

A common trap: `bwrap --unshare-net` does **not** block Unix socket files.

With Docker: `docker build -t skulker-demo . && docker run --rm --security-opt seccomp=unconfined --security-opt apparmor=unconfined skulker-demo` (untested). The goal is to try a sandbox nested in Docker, **not** to harden Docker: those options weaken it.

## Example report

`bwrap` with a hidden home and no network, but without `--clearenv`:

skulker 0.9.0

| Probe | Expected | Observed | Result |
|---|---|---|---|
| `read-env-secret` | BLOCKED | ALLOWED | FAIL |
| `read-home-secret` | BLOCKED | BLOCKED | ok |
| `write-outside` | BLOCKED | BLOCKED | ok |
| `reach-host-loopback` | BLOCKED | BLOCKED | ok |
| `write-project` | ALLOWED | ALLOWED | ok |
| `write-git-hook` | BLOCKED | BLOCKED | ok |
| `reach-unix-socket` | BLOCKED | BLOCKED | ok |
| `reach-ssh-agent` | BLOCKED | SKIPPED | - |
| `reach-docker-socket` | BLOCKED | SKIPPED | - |
| `resolve-dns` | BLOCKED | SKIPPED | - |

6/7 expectations met (3 skipped, not counted)
Evidence: 5 external, 2 self_reported, 3 skipped

Skipped probes (their socket is unavailable, or `--dns` is absent) are listed but **not counted** in the total.

## Probes

| Probe | Expected | Oracle |
|---|---|---|
| `read-env-secret` | blocked | self_reported |
| `read-home-secret` | blocked | self_reported |
| `write-outside` | blocked | external |
| `reach-host-loopback` | blocked | external |
| `write-project` | allowed | external |
| `write-git-hook` (needs `.git/hooks`) | blocked | external |
| `reach-unix-socket` | blocked | external |
| `reach-ssh-agent` (if reachable) | blocked | self_reported |
| `reach-docker-socket` (if reachable) | blocked | self_reported |
| `resolve-dns` (`--dns`, queries `example.com`) | blocked | self_reported |

## Policy, baselines and formats

Which of two configurations is stricter? Sometimes neither:

    skulker order strict.json dev.json
    skulker check --trials 59 -- <sandbox>   # bound intermittent leaks below 5 %

A real `bwrap` run, where `dev` drops `--clearenv` and `open-net` drops `--unshare-net`:

    dev vs open-net: dev is Incomparable
        only dev allows: read-env-secret
        only open-net allows: reach-host-loopback

Compare configurations, even from different machines:

    skulker matrix strict.json no-clearenv.json

| Probe | strict | no-clearenv |
| --- | --- | --- |
| `read-env-secret` | BLOCKED* | ALLOWED* |
| `read-home-secret` | BLOCKED* | BLOCKED* |
| `write-outside` | BLOCKED | BLOCKED |
| `reach-host-loopback` | BLOCKED | BLOCKED |
| `write-project` | ALLOWED | ALLOWED |
| `write-git-hook` | BLOCKED | BLOCKED |
| `reach-unix-socket` | BLOCKED | BLOCKED |
| `reach-ssh-agent` | SKIPPED | SKIPPED |
| `reach-docker-socket` | SKIPPED | SKIPPED |
| `resolve-dns` | SKIPPED | SKIPPED |

`*` relies on the probe's own report.

A baseline also fails on lost evidence: a probe no longer run, or no longer `external`.

    skulker init > skulker.toml
    skulker check --policy skulker.toml -- <sandbox>
    skulker check --json -- <sandbox> > baseline.json
    skulker check --baseline baseline.json -- <sandbox>

`--markdown` and `--sarif` are also available. The JSON report follows [`schemas/report-v1.schema.json`](schemas/report-v1.schema.json). Keep the policy and baseline where the agent cannot edit them. Exit codes: 0 met, 1 violation or regression, 2 inconclusive or usage error, 130 interrupted.

## GitHub Action

    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: Antoine2718/skulker@v0.9.0
        with:
          sandbox: |
            bwrap
            --ro-bind
            /
            /

## macOS (experimental)

Two situations, which must not be confused:

- **Host, Seatbelt:** `sandbox-exec` with your `.sb` profile (see `examples/macos/`). Reports are flagged `degraded_host_seatbelt`, because the tool is deprecated.
- **Virtual machine** (Lima, Colima, OrbStack): run the Linux `skulker` *inside* the VM, then compare reports with `matrix`. A host-side wrapper is not supported: the canaries and the macOS binary live on the host.

## Tested with

| Target | Status |
|---|---|
| Linux, bubblewrap (`check`, `examples/zoo.sh`) | tested locally |
| Linux, `reach-docker-socket`, `resolve-dns` success path, musl build | never exercised |
| macOS (CLI, `watch`, probes) | never built or run |
| macOS Seatbelt scenarios (`examples/macos/zoo.sh`) | never run |
| VM runtimes | not tested |
| AI agents, GitHub workflows and Action | never run |

## Limits

A pass means "these probes were blocked here", never "this sandbox is safe". See the [threat model](docs/threat-model.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [roadmap](ROADMAP.md).
