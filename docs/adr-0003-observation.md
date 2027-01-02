# ADR 0003: observing readers

Status: accepted, prototype built (0.16.0).

## Problem
`prove-policy` closes the reader graph *as declared*. A forgotten reader makes the proof
easier and nothing safer. So the declaration must be tested against real behaviour.

## Decision
`adiabatic observe POLICY -- COMMAND` runs a real downstream command under `strace` and
compares what it touched with the declared reader.

| Considered | Why not |
|---|---|
| `fanotify` | needs administrator rights, so most engineers could not run it |
| `inotify` | does not say which process, and misses files looked for and absent |
| `LD_PRELOAD` | static programs and direct system calls escape it |
| **`strace`** | no privilege, every child process, missing files included; slower |

Missing files matter: if `make` looks for `GNUmakefile` and finds none, the agent can
create it. An edge starts from a *name*, not only from an existing file.

## What can refute a declaration
1. The command used something the agent can write, outside the declared `reads`.
2. It executed what was declared `inert`.
3. It ran with your full rights what was declared confined. A process counts as confined
   only if `adiabatic run` or `run-policy` started it, since those prove their wall first.
4. `reads_all` promised a second check that never happened.
5. It wrote in the project somewhere not declared in `writes`, so influence goes on unseen.

## What stays open, and is never shown as green
The command failed; it used `io_uring`; it handed work to a build daemon (Docker, Nix,
Bazel); a path could not be resolved; or a program declared `inert` opened a source file,
since a trace cannot tell parsing from executing. Verdict: `NO_CONCLUSION`, exit code 2.

## The asymmetry
One run is a witness for what it did and says nothing about what it did not do. `CONFORMS`
means "this run did not contradict the declaration". Other branches of a script, other
machines, editors and people stay outside.

## Testing the sensor
`examples/falsify_sensor.py` makes random accesses it knows in advance: relative paths,
links, `..` through links, directory descriptors, threads, forks, odd file names. It found
one real defect during development: `link/../x` was simplified as text, while the kernel
follows the link first. Since then, seeds 1, 2 and 3 with 100 rounds each give 3389
distinct accesses, none missed and none invented. This tests the access methods in the
script, not all of Linux.

## Cost
On one incremental build of this project: 0.42 s without the sensor, 1.18 s with it.
