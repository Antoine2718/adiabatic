# Changelog

## [0.9.0]
- Fix: `read-home-secret` canary was derivable from the file name.
- `order`, `--trials`, theory note.

## [0.8.0]
- `matrix`, evidence counts, evidence drift in baselines, library target, Seatbelt scenarios.

## [0.7.0]
- Versioned JSON report (breaking: regenerate baselines), `oracle`, `run_id`, `SKIPPED`.
- Experimental macOS build, portable Action script, download links.

## [0.6.0]
- Renamed to skulker. Canary Unix socket, `--baseline`, `--sarif`, safer Action inputs.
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
