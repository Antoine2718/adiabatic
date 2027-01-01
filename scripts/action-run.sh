#!/usr/bin/env bash
# One argument per line, nothing is evaluated. Works with bash 3.2 (macOS).
sandbox=()
while IFS= read -r line; do
  if [ -n "$line" ]; then sandbox+=("$line"); fi
done <<< "${SANDBOX:-}"
if [ ${#sandbox[@]} -eq 0 ]; then echo "error: empty sandbox input" >&2; exit 2; fi
args=()
if [ -n "${POLICY:-}" ]; then args+=(--policy "$POLICY"); fi
if [ -n "${BASELINE:-}" ]; then args+=(--baseline "$BASELINE"); fi
exec adiabatic check ${args[@]+"${args[@]}"} -- "${sandbox[@]}"
