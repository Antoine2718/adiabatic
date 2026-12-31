# Contributing

Thanks for helping. Be respectful and assume good faith.

Before opening a pull request:

    cargo fmt
    cargo clippy --all-targets -- -D warnings
    cargo test

## Adding a probe

1. Add a `Kind` variant with its `id` and expected verdict.
2. Implement its attempt and its observation in `src/probes.rs`.
3. Judge **effects**, never what the probe claims (`read-home-secret` relies on output, a known limit).
4. Use fake data only, clean it up, and never contact third-party hosts.

Every new probe declares in its pull request: its control run (`INCONCLUSIVE` if it fails), its oracle (`external` or `self_reported`), and its support for `check`, `watch`, Linux and macOS.
