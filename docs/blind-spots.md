# Blind spots

What `adiabatic` does not cover, and what would be needed.

## The wall
- **The kernel and `bwrap` are trusted.** A flaw in either defeats every proof.
- **Writes are immediate.** `write` changes your real files. Nothing is staged for review.
- **Checks happen at launch.** The host can add a link, a socket or a file matching a
  `deny` pattern afterwards.
- **Ways in without a path** are closed one by one (theory, section 9). The list is not
  proved complete. A filter on system calls would bound it.
- **No limit** on the number of processes, disk space or output. Memory and CPU limits
  apply to each process, not to their sum.
- **New repositories** created by the program are reported afterwards, not prevented.
- **The network is all or nothing.**

## The readers
- **A declaration is only tested by the runs you observe.** One run refutes; no run proves
  that nobody else reads. Observe each important command, on each machine where it differs.
- **People and editors are not observed.** An editor that runs project tasks is a reader:
  declare it.
- **Daemons are not followed.** With Docker, Nix or Bazel, the work happens elsewhere.
  `observe` then answers `NO_CONCLUSION`.
- **Parsing or executing** cannot be told apart in a trace. `uses as code` is a guess from
  the program and the file name. The guess is only used in the cautious direction.
- **The observed command can notice the tracer**, and a hostile one could behave
  differently. Observe your own tools, before the agent has changed them.
- **`declassify` is trust.** Nothing checks it.
- **A person who reads freely** makes the question unanswerable: `READER_UNBOUNDED`.

## Information
- Declared channel capacities are not enforced, and covert channels are not counted.
- The number of bits says nothing about what they can trigger.

## Not tested anywhere yet
The macOS and musl builds, and every GitHub workflow.
