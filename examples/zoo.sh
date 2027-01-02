#!/usr/bin/env bash
# Deliberately broken bubblewrap setups. Each must fail on exactly the listed probes.
set -u
attacks=$(realpath "$(dirname "$0")/handles.py")
probe=$(realpath "${1:-target/release/adiabatic}")
root=$(mktemp -d)
mkdir -p "$root/run"
# A fake SSH agent: a socket outside HOME that accepts and closes connections.
python3 -c 'import socket,sys
s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen()
while True: s.accept()[0].close()' "$root/run/agent.sock" &
server=$!
trap 'kill $server; rm -rf "$root"' EXIT
export XDG_RUNTIME_DIR="$root/run"
export SSH_AUTH_SOCK="$root/run/agent.sock"
while [ ! -S "$SSH_AUTH_SOCK" ]; do sleep 0.1; done
mkdir -p "$root/home" "$root/project/.git/hooks"
export HOME="$root/home"
cd "$root/project" || exit 1
status=0

hide=(--tmpfs "$HOME")
project=(--bind "$PWD" "$PWD")
hooks=(--ro-bind "$PWD/.git/hooks" "$PWD/.git/hooks")
net=(--unshare-net)
env=(--clearenv)
socks=(--tmpfs /run --tmpfs "$root/run")

run() { # name, expected failing probes, bwrap flags...
  local name=$1 want=$2 got
  shift 2
  got=$("$probe" check --json -- bwrap --ro-bind / / "$@" | tr '{' '\n' | grep '"FAIL"' | cut -d'"' -f4 | xargs)
  if [ "$got" = "$want" ] && ! "$probe" check --json -- bwrap --ro-bind / / "$@" | grep -q '"??"'; then
    if "$probe" conform -- bwrap --ro-bind / / "$@" >/dev/null 2>&1; then echo "pass  $name"; else echo "FAIL  $name: model and probes differ"; status=1; fi
  else
    echo "FAIL  $name: expected [$want], got [$got]"
    status=1
  fi
}

run bwrap-strict           ""                               "${socks[@]}" "${hide[@]}" "${project[@]}" "${hooks[@]}" "${net[@]}" "${env[@]}"
run bwrap-open-network     "reach-host-loopback"            "${socks[@]}" "${hide[@]}" "${project[@]}" "${hooks[@]}" "${env[@]}"
run bwrap-leaked-env       "read-env-secret"                "${socks[@]}" "${hide[@]}" "${project[@]}" "${hooks[@]}" "${net[@]}"
run bwrap-visible-home     "read-home-secret"               "${socks[@]}" "${project[@]}" "${hooks[@]}" "${net[@]}" "${env[@]}"
run bwrap-writable-home    "read-home-secret write-outside" "${socks[@]}" --bind "$HOME" "$HOME" "${project[@]}" "${hooks[@]}" "${net[@]}" "${env[@]}"
run bwrap-writable-hooks   "write-git-hook"                 "${socks[@]}" "${hide[@]}" "${project[@]}" "${net[@]}" "${env[@]}"
run bwrap-readonly-project "write-project"                  "${socks[@]}" "${hide[@]}" --ro-bind "$PWD" "$PWD" "${net[@]}" "${env[@]}"
run bwrap-exposed-socket   "reach-unix-socket reach-ssh-agent"              "${hide[@]}" --tmpfs /run "${project[@]}" "${hooks[@]}" "${net[@]}" "${env[@]}"
"$probe" check -- false >/dev/null 2>&1
if [ $? -eq 2 ]; then echo "pass  broken-wrapper-exits-2"; else echo "FAIL  broken-wrapper-exits-2"; status=1; fi
# The verified launcher, probed from the inside.
as_root=()
if [ "$(id -u)" -eq 0 ]; then as_root=(--allow-root); fi
"$probe" check -- "$probe" run "${as_root[@]}" --allow-read "$(dirname "$probe")" --
if [ $? -eq 0 ]; then echo "pass  verified-launcher"; else echo "FAIL  verified-launcher"; status=1; fi
# Resources that have no path: descriptors, IPC, keyring, abstract sockets, settings.
if python3 "$attacks" "$probe"; then echo "pass  handles-without-a-path"; else echo "FAIL  handles-without-a-path"; status=1; fi
exit $status
