# ADR 0001: the `.adia` language

Status: accepted; revised in 0.16.0.

## Decisions
1. **Declarative, without loops, variables or expressions.** Every question about a policy
   is then a finite computation. In a general language it would be undecidable (Rice).
2. **Every word is enforced or refused.** In 0.14 and 0.15 several words parsed and did
   nothing: `deny` patterns, most assertions, two limits. A policy is read as a promise, so
   a word without effect is worse than an error.
3. **The most specific rule decides**, whatever the order of the lines.
4. **The compiler is not trusted.** The `bwrap` command it produces is parsed back and the
   policy is proved on it: exact writable trees, each `read_only` tree, each denied path.
   `run-policy` launches that same command.
5. **Two verdicts, never merged.** The wall, and the readers.

The grammar is at the top of `src/lang.rs`, next to the parser.

## Verdicts
| Line | Meaning | Exit |
|---|---|---|
| `SANDBOX_PROVED` and `READERS_CLOSED` | the wall holds and no declared reader gives the agent more rights | 0 |
| `REFUTED` | a property or an assertion fails; the witness is printed | 1 |
| `READER_AMPLIFIES` | same, but the policy does not assert `no_amplification(agent)` | 0 |
| `READERS_UNKNOWN` | the policy does not say who reads a tree the agent writes | 2 |
| `READER_UNBOUNDED` | a person reads freely | 2 |
| `NO_CONCLUSION` | outside the model | 2 |

## Comparing policies
Access depends only on the most specific rule above a path. Take the roots of both
policies: the longest root above a path decides the same way in each. So comparing the two
policies on this finite set compares them on every path. `policy-gate` also refuses
anything that *promises less*: a missing reader, assertion, deny or limit, a reader
declared weaker. Tested against brute force on 2000 random pairs.

`policy-merge` takes the lower access at each root, and keeps both sets of readers.

## Not built
Copy-on-write with review before promotion, limits on processes and output, Landlock,
seccomp and Seatbelt targets, signed certificates.
