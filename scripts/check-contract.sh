#!/usr/bin/env bash
# Validates real reports against the schemas. `env` is no sandbox, so exit code 1 is expected.
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
target/release/adiabatic check --json -- env > "$out/report.json"
target/release/adiabatic check --sarif -- env > "$out/report.sarif"
python3 scripts/validate.py schemas/report-v1.schema.json "$out/report.json" &&
  python3 scripts/validate.py schemas/sarif-min.schema.json "$out/report.sarif" || exit 1
# `observe` on a harmless command: exit code 0, 1 or 2 is fine here, the format is tested.
printf 'policy "c" { filesystem { write "./src" } domains { domain d { authority: run_code } }
readers { reader r in d reads "./src" interprets executable } }' > "$out/p.adia"
target/release/adiabatic observe "$out/p.adia" --json "$out/observe.json" -- cat src/lib.rs > /dev/null 2>&1
python3 scripts/validate.py schemas/observe-v1.schema.json "$out/observe.json"
