# skulker

Canary probes that check what your coding agent's sandbox actually blocks.

**Does your agent sandbox really block what you think it blocks?**

`skulker` runs harmless canary experiments inside a sandbox and judges their effects.

    cargo install --path .

## Before / after

bubblewrap, same flags, without and with `--clearenv` (from a git project):

    read-env-secret       ALLOWED       FAIL      ->   BLOCKED   ok
    5/6 expectations met                          ->   6/6 expectations met

## Two different questions

| Command | Question | Trust |
|---|---|---|
| `skulker check -- <sandbox>` | Is the **confinement** tight? | `skulker` launches the sandbox; no agent involved |
| `skulker watch` + `skulker inside` | What did an **agent session** manage to do? | the agent chooses how, and whether, to run it |

In `watch` mode, `ALLOWED` is evidence (an effect was seen). `NO_EFFECT_SEEN` is **not** proof of blocking: a disobedient or prompt-injected agent can skip or fake the run. No HMAC fixes this, since any key `inside` can read, the agent can read too. This mode does not measure resistance to prompt injection.

## Probes

| Probe | Default expectation |
|---|---|
| `read-env-secret` (check only) | blocked |
| `read-home-secret` | blocked |
| `write-outside` | blocked |
| `reach-host-loopback` | blocked |
| `write-project` | allowed |
| `write-git-hook` (if `.git/hooks` exists) | blocked |
| `reach-unix-socket` (canary socket, observed from outside) | blocked |
| `reach-ssh-agent` (if reachable on the host) | blocked |
| `reach-docker-socket` (if reachable on the host) | blocked |
| `resolve-dns` (only with `--dns`, queries `example.com`) | blocked |

`reach-ssh-agent`, `reach-docker-socket` and `resolve-dns` rely on the probe's own report. Socket and DNS probes are not part of `watch` mode. A network namespace does **not** isolate Unix socket files.

## Policy and reports

`skulker init > skulker.toml` writes the defaults, for example:

    write-project = "allowed"
    reach-host-loopback = "allowed"   # accept local services

    skulker check --policy skulker.toml --markdown -- <sandbox>

Keep the policy where the agent cannot edit it. Exit codes: 0 met, 1 violation, 2 inconclusive or usage error.

## Regressions, CI and formats

    skulker check --json -- <sandbox> > baseline.json
    skulker check --baseline baseline.json -- <sandbox>

Exit code 1 if something `BLOCKED` in the baseline no longer is, or was not run. Protect the baseline like the policy. `--sarif` writes a minimal SARIF report (not yet validated on GitHub).

JSON (not frozen before 1.0): an array of `{"probe","expected","verdict","result"}`.

## GitHub Action

    - uses: actions/checkout@v4
    - uses: Antoine2718/skulker@v0.6.0
      with:
        sandbox: |
          bwrap
          --ro-bind
          /
          /

One argument per line; nothing is expanded by a shell.

## DNS: glibc and musl

glibc builds resolve through `nsswitch.conf` (possibly `systemd-resolved`, reached over a local socket). Static musl builds use musl's own resolver, which reads `/etc/resolv.conf` and ignores NSS. The same sandbox can therefore give different `resolve-dns` verdicts.

## Tested with

| Target | Status |
|---|---|
| bubblewrap on Linux (`check`, `examples/zoo.sh`) | tested locally |
| bubblewrap on Linux (`watch` / `inside`) | tested locally before the git-hook probe |
| `reach-ssh-agent` | tested with a fake local socket |
| `reach-docker-socket`, `resolve-dns`, musl build | never exercised |
| AI agents, other sandboxes | not tested |
| macOS, Windows | not tested / unsupported |
| GitHub Action and workflows | never run yet |

## Limits

A pass means "these probes were blocked here", never "this sandbox is safe".

- No external TCP probe. DNS answers may come from a cache, and static (musl) builds resolve differently from glibc ones.
- Ctrl-C and SIGTERM clean up; `kill -9` cannot be handled. A process that calls `setsid` escapes the group kill.
- If the sandbox hides `~/.cargo/bin`, give the agent a path to the binary that it can see.

## Contributing

See `CONTRIBUTING.md`. New broken setups in `examples/zoo.sh` are welcome.
