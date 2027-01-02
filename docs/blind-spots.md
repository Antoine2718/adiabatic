# Blind-spot audit

Everything `adiabatic` does not prove, grouped by the layer that should eventually carry
it. The honest value of the tool is that this list is written down, not that it is empty.

## Execution wall (mostly built)

- **Kernel and `bwrap` correctness.** Every `PROVED` is relative to the model of the
  kernel, not the kernel. A namespace-escape bug defeats it.
- **Fragment only.** Flags the mount model does not know yield `NO_CONCLUSION`, never a
  silent pass.
- **TOCTOU.** Hazard checks (hard links, sockets, foreign resources) run at launch. The
  host can create a link or socket afterwards. Narrowing this needs a snapshot or a
  post-`pivot_root` re-check; not built.
- **Path-less handles.** Descriptors, System V IPC, the session keyring and kernel
  settings are reached without a path and are closed one by one (theory §9). The list is
  from enumeration, not a completeness proof. A seccomp allowlist would bound it; not
  built.
- **Root caller.** As real root the program keeps root's uid and can read root-owned
  files by owner permission. `run` refuses unless `--allow-root`.

## Reader graph (core built, enforcement not)

- **The graph is declared, not observed.** `prove-policy` trusts the `readers` block. If
  a real downstream process opens the agent's files and is not in the block, the model is
  wrong and says nothing. **Reader-conformance** — watch, with `fanotify`/`inotify`, which
  host processes open files in the writable trees after a session, and refute the model on
  any undeclared opener — is designed and not built. It is the reader-graph analogue of
  `conform` for the wall.
- **Conjunctive delegation.** The model has single-edge delegation. A reader that acts
  only on two artifacts together (a quorum, a co-signed change) is not expressed. The
  access-matrix literature (Sandhu's typed access matrix) is the place to extend it, and
  the decidability frontier there is sharp (HRU is undecidable in general, PSPACE-complete
  without creation).
- **Revocation.** Authority is monotone here: once an edge exists it stays. Non-monotone
  revocation (a reader that loses a right) is unmodelled.
- **The human is an unbounded interpreter.** Free text is a program for a person, so a
  human reading arbitrary output makes safety unclosable, correctly reported as
  `READER_UNBOUNDED`. The only escape is to restrict the human to a finite, pre-approved
  action set — a product decision, not a theorem. No theorem is claimed for an unbounded
  human, and any tool that claims one should be distrusted.

## Information flow (specified, not built)

- **Joint capacity.** Per-channel metrics are wrong (`K`, `S ⊕ K`). The right bound is a
  min-cut on the flow graph (McCamant & Ernst), giving total leaked bits. Not computed.
- **Acceptability of each gate value.** A one-bit output can still carry "deploy". A
  bounded output gate needs every possible value checked, not just their count.
- **Trained artifacts.** If the agent's output is a model, undetectable backdoors exist
  under cryptographic assumptions (Goldwasser et al.): content inspection cannot catch
  them. Only bounding the reader's authority helps.

## Resource limits (partly built)

- **Built:** `max_cpu_seconds` (`RLIMIT_CPU`) and `max_memory_bytes` (`RLIMIT_AS`),
  enforced per process. `RLIMIT_AS` counts all mapped memory, so a tight value can stop an
  interpreter from starting; set it with headroom.
- **Not built:** `max_pids` (`RLIMIT_NPROC` is per-user, not per-sandbox; a cgroup is the
  right tool) and `max_output_bytes` (declared and reported only).

## Distribution and CI (unverified here)

- The musl and macOS builds and every GitHub workflow have not run in this environment.
- `network loopback` does not compile (bwrap cannot give loopback-only); it is
  `NO_CONCLUSION`.
