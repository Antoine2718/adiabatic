# Road to 1.0

1. CI green on GitHub, including `examples/zoo.sh` and the musl smoke test.
2. Unix socket and DNS probes verified end to end, both allowed and blocked.
3. Exit codes and JSON schema documented and frozen.

Later: cgroup or PID namespace cleanup (`setsid` escapes today), presets for firejail and nsjail.
