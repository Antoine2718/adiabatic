#!/usr/bin/env bash
# A fake `adiabatic` prints its arguments, so the parsing is tested exactly.
set -eu
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
printf '#!/bin/sh\nprintf "<%%s>" "$@"\n' > "$tmp/adiabatic"; chmod +x "$tmp/adiabatic"
got=$(PATH="$tmp:$PATH" SANDBOX=$'bwrap\n--ro-bind\n\n/my dir\n$HOME\n' POLICY="a b.toml" BASELINE= bash "$(dirname "$0")/action-run.sh")
want='<check><--policy><a b.toml><--><bwrap><--ro-bind></my dir><$HOME>'
if [ "$got" = "$want" ]; then echo "action args: ok"; else echo "got $got"; exit 1; fi
