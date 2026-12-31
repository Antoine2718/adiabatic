# Threat model and limits

A pass means "these probes were blocked here", never "this sandbox is safe".

## Evidence
- `external`: the parent observes the effect (files, TCP listener, canary Unix socket).
- `self_reported`: the verdict relies on the probe's output. A canary that comes back proves a read; `BLOCKED` is weaker.
- `unobserved`: the probe was skipped.

## watch / inside
The agent decides whether and how to run `inside`. `ALLOWED` is evidence; `NO_EFFECT_SEEN` is not proof of blocking.

## DNS
`resolve-dns` does not separate a local stub (127.0.0.53, NSS sockets) from external resolution, and answers may be cached. glibc follows `nsswitch.conf`; musl reads `/etc/resolv.conf` and ignores NSS.

## Cleanup
Signals are handled for SIGINT, SIGTERM and SIGHUP. `kill -9` cannot be. A process calling `setsid` escapes the group kill; cgroup v2 or a PID namespace would be needed.
