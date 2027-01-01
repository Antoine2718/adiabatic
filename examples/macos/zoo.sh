#!/usr/bin/env bash
# Seatbelt scenarios (macOS only). `sandbox-exec` is deprecated: this measures, it does not endorse.
set -u
here=$(cd "$(dirname "$0")" && pwd -P)
bin=$(cd "$here/../../target/release" && pwd -P)
# A short path: macOS limits Unix socket paths to about 104 bytes.
root=$(cd "$(mktemp -d /tmp/sk.XXXXXX)" && pwd -P)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/home" "$root/project/.git/hooks"
export HOME="$root/home"
unset XDG_RUNTIME_DIR SSH_AUTH_SOCK
cd "$root/project" || exit 1
box=(sandbox-exec -D "HOME=$HOME" -D "PROJECT=$PWD" -D "BIN=$bin" -f "$here/strict.sb")

"$bin/adiabatic" check -- "${box[@]}" /usr/bin/env -i
strict=$?
"$bin/adiabatic" check -- "${box[@]}"
leaky=$? # without `env -i` the canary variable leaks
echo "strict: $strict (want 0), inherited env: $leaky (want 1)"
[ "$strict" -eq 0 ] && [ "$leaky" -eq 1 ]
