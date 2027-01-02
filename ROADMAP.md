# Road to 1.0

1. CI green on GitHub, including `examples/zoo.sh` and the musl smoke test.
2. Unix socket and DNS probes verified end to end, both allowed and blocked.
3. Exit codes and JSON schema documented and frozen.

## Reader graph (0.14.0+)
4. Reader-conformance: observe, with fanotify/inotify, which host processes open the agent's files, and refute a policy whose `readers` block omits an observed opener.
5. Min-cut output-capacity bound; conjunctive delegation and revocation (typed access matrix).
6. `merge` of policies with a lost-invariant diagnostic.

Later: cgroup PID/memory limits, TOCTOU narrowing, Landlock/seccomp back ends, presets for firejail and nsjail.
