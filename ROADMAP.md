# Road to 1.0

1. Continuous integration green on GitHub, with the end-to-end tests really running.
2. `observe` used on ten real projects by people who did not write it.
3. The JSON formats and exit codes frozen.

Then, in order of value:
- staged writes: the agent works on a copy, and a reviewed diff is promoted;
- a filter on system calls, to bound the ways in without a path;
- limits on processes and output (cgroup v2);
- a machine-checked proof of the path theorem (Lean);
- revocation in the language; observation of editors and daemons.
