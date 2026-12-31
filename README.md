# skulker

Canary probes that check what your coding agent's sandbox actually blocks.

**Contents:** [Download](#download-(once-v1.0-is-released---coming-soon)) · [Quick start](#quick-start) · [Example report](#example-report) · [Probes](#probes) · [Policy, baselines and formats](#policy-baselines-and-formats) · [GitHub Action](#github-action) · [macOS](#macos-experimental) · [Tested with](#tested-with) · [Limits](#limits) · [Contributing](#contributing)

## Download (once v1.0 is released - coming soon)

**[⬇ Linux (x86_64)](https://github.com/Antoine2718/skulker/releases/latest/download/skulker-linux-x86_64.tar.gz)** · **[⬇ macOS (Intel and Apple Silicon)](https://github.com/Antoine2718/skulker/releases/latest/download/skulker-macos-universal.tar.gz)**

The links work once a stable release is published. Then `tar -xzf skulker-*.tar.gz && ./skulker --version`. The macOS binary is not signed: after a browser download, run `xattr -d com.apple.quarantine skulker`. From source: `cargo install --path .`

## Quick start

    skulker check -- <your sandbox command>   # test a sandbox
    skulker watch                             # then ask your agent to run: skulker inside

A common trap: `bwrap --unshare-net` does **not** block Unix socket files.

With Docker: `docker build -t skulker-demo . && docker run --rm --security-opt seccomp=unconfined --security-opt apparmor=unconfined skulker-demo` (untested). The goal is to try a sandbox nested in Docker, **not** to harden Docker: those options weaken it.

## Example report

`bwrap` with a hidden home and no network, but without `--clearenv`:

skulker 0.8.0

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
      - uses: Antoine2718/skulker@v0.8.0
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
