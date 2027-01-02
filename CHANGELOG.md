# Changelog

## [0.16.0]
**Policies written for 0.14 or 0.15 must be reviewed: several words had no effect.**
- Fixed, security: `deny` patterns were never applied, `assert` was ignored except `no_amplification`, `max_output_bytes` and `max_pids` were not enforced, and `cow_write` wrote to the real files. Each word is now enforced or refused.
- Fixed, security: `policy-gate` accepted a policy that dropped its denies, readers or assertions.
- Fixed, security: `reads "a", "b"` required both, which hid real edges. It now means any; `reads_all` means all.
- Fixed, security: `run-policy` accepted root. All of `.git` is now read-only, not only hooks and config.
- Fixed: a reader that only copies the agent's output carries its influence further.
- A policy that says nothing about who reads a tree no longer counts as closed.
- New: `observe` traces a real command and compares it with the declared readers.
- New: `learn` drafts a policy from a real command; `doctor` says what the machine lacks.
- New: `unread`, `env`, line numbers in errors, a next step under each verdict.
- `policy-implies` is replaced by `policy-gate`; `policy-merge` prints a policy.
- `examples/falsify_sensor.py`: random known accesses against the sensor.

## [0.15.0]
- Reader graph is now a least fixpoint: control chains through domain `writes` targets.
- Conjunctive delegation (`reads "a", "b"`): a two-person rule does not amplify the agent.
- Declassification gates (`declassify`): a sanitiser fires without extending the chain.
- Revocation with temporal persistence (`close_temporal`): a revoked right does not un-leak.
- Output-capacity bound by min-cut (`channels` block), with the non-additivity caveat.
- `merge` (the meet), `policy-merge` and `policy-gate` (a CI gate with a replayable witness).
- Divergence taxonomy (`attest`): charge a proof-reality gap to compiler, kernel, undeclared reader or blind probe.
- docs/adr-0002-reader-theory.md.

## [0.14.0]
- The `.adia` policy language: declarative, non-Turing-complete (lexer, parser, type-check).
- `compile`, `prove-policy`, `run-policy`, `policy-diff`, `policy-implies`.
- Reader graph and `Auth*`: the four-verdict matrix (SANDBOX_PROVED, REFUTED, READER_UNBOUNDED, NO_CONCLUSION). An unbounded reader is never a global proof.
- Resource limits: `max_cpu_seconds` and `max_memory_bytes` via setrlimit.
- docs/adr-0001-adia.md (grammar, semantics, built-vs-designed) and docs/blind-spots.md.

## [0.13.0]
- Security: `run` no longer leaks inherited descriptors, System V shared memory or the session keyring.
- Security: run by root, the program kept all capabilities and could write global kernel settings. Capabilities are dropped and `/proc/sys` is read-only.
- `run` refuses a caller that is really root, unless `--allow-root`.
- `prove`: new properties `host-ipc-unreachable`, `kernel-settings-sealed`, `privileges-dropped`, `caller-is-not-root`. `--unshare-user-try` proves nothing.
- `examples/handles.py`: attacks on resources that have no path, with controls.

## [0.12.0]
- Fix: hard links and sockets in the project bypassed `run`. New property `no-foreign-resource`, falsification campaign.

## [0.11.0]
- `run`: default-deny launcher that refuses to start without a proof. New properties: read confinement, host processes, git config. `--ro-bind / /` is now refuted.

## [0.10.0]
- Renamed to adiabatic. Formal model of `bwrap`: `prove` and `conform`.

## [0.9.0]
- Fix: `read-home-secret` canary was derivable from the file name.
- `order`, `--trials`, theory note.

## [0.8.0]
- `matrix`, evidence counts, evidence drift in baselines, library target, Seatbelt scenarios.

## [0.7.0]
- Versioned JSON report (breaking: regenerate baselines), `oracle`, `run_id`, `SKIPPED`.
- Experimental macOS build, portable Action script, download links.

## [0.6.0]
- Renamed to adiabatic. Canary Unix socket, `--baseline`, `--sarif`, safer Action inputs.
- `watch`: `NOT OBSERVED` is now `NO_EFFECT_SEEN`, marked `unproven`.

## [0.5.0]
- Ctrl-C cleanup, process group kill, SSH agent, Docker socket and DNS probes, static musl release.

## [0.4.0]
- Git hook probe, random canaries, `NOT OBSERVED` verdict in watch mode, sandbox zoo.

## [0.3.0]
- `watch` / `inside` mode for agents with a built-in sandbox, hints on failures.

## [0.2.0]
- Environment secret probe, hex-encoded reads, policy file, Markdown report, GitHub Action.

## [0.1.0]
- Four probes: read a secret, write outside the project, reach host loopback, write in the project.
- Control runs, JSON output, 10 s timeout.
