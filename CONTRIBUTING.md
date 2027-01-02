# Contributing

Thanks for helping. Be respectful and assume good faith.

Before opening a pull request:

    cargo fmt
    cargo clippy --all-targets -- -D warnings
    cargo test

The end-to-end tests need `bubblewrap` and `strace`. Without them they skip themselves: run
`cargo test -- --nocapture` and check that no line starts with `skipped`.

## Reporting a counterexample

- **The sensor misses a file:** the command, and the access it made. Ideally a new way in
  `examples/falsify_sensor.py`.
- **The wall lets something through:** privately, see [SECURITY.md](SECURITY.md).

## Changing the language

A new word in `.adia` comes with the code that enforces it and a test that fails without
it. If it cannot be enforced, the parser must refuse it.

## Adding a probe

1. Add a `Kind` variant with its `id` and expected verdict.
2. Implement its attempt and its observation in `src/probes.rs`.
3. Judge **effects**, never what the probe claims (`read-home-secret` relies on output, a known limit).
4. Use fake data only, clean it up, and never contact third-party hosts.

Every new probe declares in its pull request: its control run (`INCONCLUSIVE` if it fails), its oracle (`external` or `self_reported`), and its support for `check`, `watch`, Linux and macOS.
