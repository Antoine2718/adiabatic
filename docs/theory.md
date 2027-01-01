# What a probe can and cannot prove

The mathematics here is classical. The aim is to state exactly what each verdict means.

## Model
A sandbox $S$ determines a set $A(S)$ of actions that succeed. A policy is a set $F$ of forbidden actions. $S$ is **safe** when $A(S) \cap F = \varnothing$: a statement about *every* element of $F$. A probe is one $a \in F$; running it asks whether $a \in A(S)$.

## 1. Finite testing refutes, it never verifies
**Proposition.** Let $T$ be a finite set of probes with $F \setminus T \neq \varnothing$, and $S$ a sandbox passing all of them. With no further assumption on sandboxes, there is an unsafe $S'$ giving the same verdicts.

*Proof.* Pick $a^* \in F \setminus T$ and let $A(S') = A(S) \cup \{a^*\}$. Then $S'$ agrees with $S$ on $T$, and $a^* \in A(S') \cap F$. $\square$

A single `ALLOWED` settles the question negatively. No number of `BLOCKED` settles it positively.

## 2. Canaries as a distinguishing experiment
Secrecy is a non-interference property (Goguen and Meseguer, 1982): what an observer sees must not depend on the secret. It compares pairs of executions, so it is a *hyperproperty* (Clarkson and Schneider, 2010). `skulker` does not verify it; it looks for a violation.

**Proposition.** Let $k$ be uniform in $\{0,1\}^{128}$ and reachable only through the protected resource. If no information flows from it to the observer, an output offering $m$ candidate strings contains $k$ with probability at most $m \cdot 2^{-128}$.

*Proof.* The output is independent of $k$. Each candidate equals $k$ with probability $2^{-128}$; apply the union bound. $\square$

The hypothesis "only through the resource" matters. Up to 0.8.0 the file secret also appeared in the file's name, which the probe received as an argument: the proposition did not apply. Writing this proof exposed the bug.

It covers the two read probes. Socket and DNS probes rest on the probe's honesty; write and network probes assume no third party produces the token.

## 3. Repetition
If a leak occurs independently with probability $p$ per run, $n$ clean runs have probability $(1-p)^n$. The one-sided 95 % upper bound solves $(1-p)^n = 0.05$:
$$p_{\max} = 1 - 0.05^{1/n} \approx 3/n.$$
One run gives $p_{\max} = 0.95$; getting below $0.05$ takes $n = 59$. This bounds the *randomness of one probe*, and says nothing about untested actions (section 1).

## 4. Order, not score
Define $S \preceq S'$ when $A(S) \cap T \subseteq A(S') \cap T$. On reports where every probe of $T$ is decided, this is a preorder (reflexive and transitive, inherited from $\subseteq$). Two sandboxes can be **incomparable**, so "6/7" against "5/7" does not say which is stricter. With undecided probes, `skulker order` answers `Undetermined` unless it has witnesses in both directions. The order is on observed verdicts, not on the sandboxes themselves.

## Open questions
1. **Completeness under structure.** Section 1 assumes nothing about $S$. If policies are restricted, for instance to at most $r$ path-prefix rules on a file tree, which finite probe sets identify the policy? Compare conformance testing of finite-state machines (Chow, 1978) and learning from membership queries (Angluin, 1987).
2. **Adaptive agents.** An agent chooses its next action from what it observed. What should a probe strategy look like against it?
3. **How much leaks.** Replace yes/no by a measure of leaked bits (quantitative information flow; Smith, 2009).

A counterexample, a sharper statement or an answer to any of these is a welcome contribution.
