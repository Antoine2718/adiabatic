# What a probe can and cannot prove

The mathematics here is classical. The aim is to state exactly what each verdict means.

## Model
A sandbox $S$ determines a set $A(S)$ of actions that succeed. A policy is a set $F$ of forbidden actions. $S$ is **safe** when $A(S) \cap F = \varnothing$: a statement about *every* element of $F$. A probe is one $a \in F$; running it asks whether $a \in A(S)$.

## 1. Finite testing refutes, it never verifies
**Proposition.** Let $T$ be a finite set of probes with $F \setminus T \neq \varnothing$, and $S$ a sandbox passing all of them. With no further assumption on sandboxes, there is an unsafe $S'$ giving the same verdicts.

*Proof.* Pick $a^* \in F \setminus T$ and let $A(S') = A(S) \cup \{a^*\}$. Then $S'$ agrees with $S$ on $T$, and $a^* \in A(S') \cap F$. $\square$

A single `ALLOWED` settles the question negatively. No number of `BLOCKED` settles it positively.

## 2. Canaries as a distinguishing experiment
Secrecy is a non-interference property (Goguen and Meseguer, 1982): what an observer sees must not depend on the secret. It compares pairs of executions, so it is a *hyperproperty* (Clarkson and Schneider, 2010). `adiabatic` does not verify it; it looks for a violation.

**Proposition.** Let $k$ be uniform in $\{0,1\}^{128}$ and reachable only through the protected resource. If no information flows from it to the observer, an output offering $m$ candidate strings contains $k$ with probability at most $m \cdot 2^{-128}$.

*Proof.* The output is independent of $k$. Each candidate equals $k$ with probability $2^{-128}$; apply the union bound. $\square$

The hypothesis "only through the resource" matters. Up to 0.8.0 the file secret also appeared in the file's name, which the probe received as an argument: the proposition did not apply. Writing this proof exposed the bug.

It covers the two read probes. Socket and DNS probes rest on the probe's honesty; write and network probes assume no third party produces the token.

## 3. Repetition
If a leak occurs independently with probability $p$ per run, $n$ clean runs have probability $(1-p)^n$. The one-sided 95 % upper bound solves $(1-p)^n = 0.05$:
$$p_{\max} = 1 - 0.05^{1/n} \approx 3/n.$$
One run gives $p_{\max} = 0.95$; getting below $0.05$ takes $n = 59$. This bounds the *randomness of one probe*, and says nothing about untested actions (section 1).

## 4. Order, not score
Define $S \preceq S'$ when $A(S) \cap T \subseteq A(S') \cap T$. On reports where every probe of $T$ is decided, this is a preorder (reflexive and transitive, inherited from $\subseteq$). Two sandboxes can be **incomparable**, so "6/7" against "5/7" does not say which is stricter. With undecided probes, `adiabatic order` answers `Undetermined` unless it has witnesses in both directions. The order is on observed verdicts, not on the sandboxes themselves.

## Open questions
1. **Completeness under structure.** Section 1 assumes nothing about $S$. If policies are restricted, for instance to at most $r$ path-prefix rules on a file tree, which finite probe sets identify the policy? Compare conformance testing of finite-state machines (Chow, 1978) and learning from membership queries (Angluin, 1987).
2. **Adaptive agents.** An agent chooses its next action from what it observed. What should a probe strategy look like against it?
3. **How much leaks.** Replace yes/no by a measure of leaked bits (quantitative information flow; Smith, 2009).

A counterexample, a sharper statement or an answer to any of these is a welcome contribution.

## 5. From testing to proof, inside a model
Section 1 assumed nothing about sandboxes. Add structure: a `bwrap` command is a finite sequence of mounts $(m_i, \alpha_i)$, and the access of a path $p$ is $\alpha_i$ for the **last** $i$ such that $m_i$ is a prefix of $p$ (hidden if there is none).

**Theorem.** Let $R$ be a directory, $E$ a finite set of excluded directories and $M = \{m_i\}$. A property of the access holds for **all** paths under $R$ and outside $E$ if and only if it holds on the elements of $\{R\} \cup M \cup E$ that are under $R$ and outside $E$.

*Proof.* "Only if" is clear. Conversely take such a path $p$ and let $r$ be the longest prefix of $p$ in $\{R\} \cup M \cup E$ that lies under $R$. Since $r$ is a prefix of $p$, it is outside $E$. The mounts that are prefixes of $p$ are exactly those that are prefixes of $r$: prefixes of $p$ are totally ordered, and $r$ is the longest relevant one. So $p$ and $r$ have the same access. $\square$

Infinitely many paths are decided by at most $|M| + |E| + 1$ evaluations. This answers open question 1 for this class. The code is also checked against brute force on small trees.

### Hypotheses (where a proof can be wrong)
The kernel and `bwrap` behave as modelled; mounted paths are canonical; no symlink or hard link crosses a boundary; binds do not relocate paths; no inherited file descriptor, capability or helper process gives another route; abstract sockets, `/proc` and kernel interfaces are not modelled. Unknown flags yield **no conclusion**.

`adiabatic conform` tests the model against reality. A disagreement refutes the model or reveals a sandbox defect; agreement does not prove the hypotheses.

For arbitrary programs instead of this fragment, non-trivial behavioural properties are undecidable (Rice). The art is choosing fragments that are both useful and decidable.

## 6. A proof is only as good as its specification
In 0.10.0 this sandbox had every property `PROVED`:

    bwrap --ro-bind / / --tmpfs $HOME --bind $PWD $PWD --ro-bind $PWD/.git/hooks $PWD/.git/hooks --tmpfs /run --unshare-net --clearenv

A process inside could still connect to a host Unix socket in `/tmp` (a `tmux` server there would give command execution outside) and list host processes in `/proc`. No proof was wrong: the properties did not mention them. Listing what to **forbid** misses what one did not think of. Since 0.11.0 the specification lists what is **allowed** (project and system directories), and everything else must be hidden.

## 7. Trying to refute it (0.12.0)
**Model.** `examples/falsify.rs` draws random mount sequences and compares the model with `bwrap` 0.9.0 on one Linux machine. Seeds 7, 11 and 23, 3000 configurations each: 108 000 observations, no disagreement. This is evidence for the mount semantics, not a proof.

**Hypotheses.** Two of them were false in ordinary projects, while 0.11.0 proved every property:

- a hard link from the project to a file outside let `run` modify that file;
- a Unix socket file in the project let `run` talk to a host daemon.

Both are now checked. For each inode, if fewer names are found in the visible trees than its link count, a name exists outside. The check holds at launch time only: the host can create a link or a socket afterwards (a time-of-check to time-of-use gap). System directories and host submounts are not scanned.

## 8. What confinement cannot do
The agent writes files that someone uses later, with other rights. No mount policy settles
that: `prove` and `conform` are functions of the wall, while the harm also depends on the
reader. Hence the reader graph ([ADR 0002](adr-0002-reader-theory.md)) and its observation
([ADR 0003](adr-0003-observation.md)).

Git is such a reader: it runs commands named in its own metadata. Until 0.16 only the hooks
and the main configuration file were read-only, which was not enough. All of `.git` is now.
If the program creates a repository elsewhere in a writable tree, `run` and `run-policy`
report it at the end; they do not prevent it.

## 9. Paths are only one kind of handle (0.13.0)
Sections 5 to 7 quantify over **paths**. Security is about **resources**: inodes, processes, memory segments, keys, kernel settings. Let $H$ be the set of handles a process can name and $\rho : H \rightharpoonup R$ the partial map that resolves a handle to a resource. What the process reaches is $\rho(H)$. The theorem of section 5 describes $\rho$ on paths only, and three things can go wrong.

**$\rho$ is not injective.** Two hard links name one inode, so hiding one name protects nothing (section 7).

**$\rho$ is not constant.** A symlink is resolved when it is opened. Links to unmounted targets lead nowhere, but the host can change the tree after the launch-time checks.

**$H$ contains more than paths.** No mount can hide a resource that is not reached by a path. `examples/handles.py` measures five cases, each with a control run outside any sandbox:

| Handle | Mounts only | What closes it in `run` |
|---|---|---|
| inherited file descriptor | leaks | close-on-exec on everything above stdio |
| System V shared memory id | leaks, read and write | `--unshare-ipc` |
| session keyring | leaks | a new anonymous session keyring |
| abstract socket name | leaks | `--unshare-net` |
| global kernel settings in a fresh `/proc` (caller is root) | writable | `--ro-bind /proc/sys /proc/sys` |

Descriptors and keyrings belong to the calling process, not to the `bwrap` command, so `prove` cannot decide them and says so.

### A wrong fix, kept as a lesson
Run by root, `bwrap` created no user namespace and the program kept every capability. The first fix dropped them all and was recorded as closing `core_pattern`, a setting that can make the kernel run a program on the host. It did not. With `CapEff = 0` the kernel still granted the write, because for global settings it compares the *uid* with root's and consults no capability. A user namespace does not help when uid 0 inside maps to uid 0 outside. The evidence was on screen (the file still opened for writing) and was explained away. Permission here was measured with `access(2)`; no write was attempted.

### What remains
- A caller that is really root keeps root's uid: root's files in `/etc` stay readable and `/proc/mtrr` still passes the permission check. `run` therefore refuses, unless `--allow-root` accepts it. Root inside a rootless container is recognised and allowed.
- A key whose owner made it readable by user can still be read by its id. Closing this needs a seccomp filter on `keyctl`.
- This list of handles comes from enumeration, not from a proof that it is complete. Bounding $H$ means restricting system calls, which is the natural next step (seccomp).
