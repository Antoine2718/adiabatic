#!/usr/bin/env bash
# Validates real reports against the schemas. `env` is no sandbox, so exit code 1 is expected.
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
target/release/adiabatic check --json -- env > "$out/report.json"
target/release/adiabatic check --sarif -- env > "$out/report.sarif"
python3 scripts/validate.py schemas/report-v1.schema.json "$out/report.json" &&
  python3 scripts/validate.py schemas/sarif-min.schema.json "$out/report.sarif"
