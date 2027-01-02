# Research programme

**Question.** For which classes of confinement policies can safety be *decided*, and how can the model behind the decision be tested?

This follows the AI Control stance (Greenblatt et al., 2023, arXiv:2312.06942): do not rely on the model being trustworthy.

| Axis | In adiabatic today | Open here | Out of scope for now |
|---|---|---|---|
| Formal verification | decision procedure for a `bwrap` fragment, conformance testing | symlinks, relocating binds, Landlock, Seatbelt; a machine-checked proof (Lean) | verifying the kernel |
| Supervising stronger agents | external oracles that do not trust the agent | certificates a third party can check | zero-knowledge proofs (they certify a computation, not an intention) |
| Mechanistic estimation | none | none | yes |
| Who uses the agent's output | reader graph, observed on real commands (`observe`) | coverage: how many runs, chosen how, before silence means something? | people and editors |
| Games and multi-agent risk | none | adaptive choice of probes | collusion |

## Limits of the wider programme
- **Handles that are not paths.** Descriptors, IPC ids, keys and the caller's uid escape the mount model (theory, section 9). The known ones are closed one by one; a seccomp allowlist would bound them all.
- **Information flow.** A hidden secret has zero flow in the model, which is stronger than a bound. For data the agent can read, with free writes to the project, no useful bound exists: the output channel must be restricted first.
- **Quotas.** `rlimit` values apply per process. An aggregate bound needs cgroup v2, which is not expressed in a `bwrap` command.
- **Refinement to the kernel.** Out of reach here. seL4 shows what a machine-checked kernel proof involves.

## Next problems
0. **Audit budget** (AI Control). An untrusted agent makes `n` changes and a reviewer can read `b`. Which randomised choice minimises the chance that `k` bad changes all go unread, against an agent that knows the rule but not the coin flips? Start by proving that uniform sampling gives C(n-k, b) / C(n, b) and is optimal, then add an imperfect reviewer.
1. **Lean formalisation** of the theorem of section 5. Small and self-contained.
2. **Symlinks.** Extend the model; does a finite set of representatives still exist?
3. **Query complexity.** The policy is unknown but has at most $r$ mounts on a finite file tree, and one may only probe paths. How many probes identify the access function, in the worst case? Related in spirit to the query-complexity problems MAIS-O25 and O26 of the [MAIS registry](https://github.com/Math-for-AI-Safety/MAIS), which concern causal models. Problem 3 could be proposed there once stated precisely and checked against the literature.
