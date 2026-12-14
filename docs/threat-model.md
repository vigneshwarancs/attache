# Threat model

## Assets

1. **Attribute values** in the vault (birth date, salary, country, …).
2. **The signing key**, which makes answers and ledger records attributable.
3. **The knowledge budget** — the record of what each counterparty has
   already learned. Losing it is equivalent to resetting every floor.

## Actors

| Actor | Capabilities | Goal |
|---|---|---|
| Honest counterparty | Asks permitted questions | Learn what it needs |
| Curious counterparty | Asks any permitted question, in any order, adaptively | Learn more than the policy intends |
| Colluding counterparties | Share every answer they receive | Pool budgets |
| Network attacker | Replays or alters answers in transit | Forge or reuse answers |
| Disk thief | Reads files at rest | Extract values or keys |
| Local file editor | Edits files but lacks the passphrase | Reset budgets |
| Local malware as the user | Everything the user can do | Anything |

## Guarantees and the mechanism behind each

| Guarantee | Mechanism | Tested by |
|---|---|---|
| A counterparty never learns a raw value unless the floor is 1 | Predicate-only answers; floors enforced on feasible-set size | `TestBinarySearchAttackHitsFloor`, `TestFloorNeverBreached` |
| No sequence of questions narrows an attribute below its floor | Feasible set `K` tracked per scope; both answer branches checked | `TestFloorNeverBreached`, `TestRefusalsAreIndependentOfSecret` (class-size check) |
| Refusals carry no information about the secret | Decision reads only `K`, the question region and the floor | `TestRefusalsAreIndependentOfSecret` (mutation-tested) |
| Colluding counterparties cannot pool budgets | `scope: global` (the default) shares one `K` | `TestGlobalScopePoolsCounterparties` |
| Answers cannot be altered, re-targeted or extended | Ed25519 over the canonical claim with domain separation; nonce; expiry | `TestVerifyRejects` |
| Budgets survive restarts | Knowledge rebuilt by replaying the ledger | `TestReplayRestoresKnowledge` |
| Editing the ledger is detected | Hash chain plus per-record signature | `TestTamperingIsDetected`, `TestRewrittenChainFailsSignature` |
| Truncating or deleting the ledger is detected | Ledger head stored inside the encrypted vault | `TestLedgerTamperingFailsClosed` |
| A stolen vault does not reveal values or keys | Argon2id (64 MiB, t=3) + AES-256-GCM; header authenticated | `TestTamperingIsDetected` (vault), `TestRoundTrip` |
| Two processes cannot fork the ledger | Exclusive `flock` on the vault | `TestSecondOpenIsLocked` |

## Known limitations

- **Cross-attribute inference.** Floors are per attribute; correlations between
  attributes are not modelled.
- **Uniform-prior bits.** The "bits" figure assumes a uniform prior and is for
  humans. Enforcement uses set size, which does not depend on a prior — but
  a counterparty with a sharp prior (birth dates cluster) learns more per
  answer than the figure suggests. Choose floors with that in mind.
- **Snapshot rollback.** Restoring an older vault *and* the matching older
  ledger resets the budget to that snapshot. Fixing it needs a monotonic
  counter outside the filesystem.
- **Value edits.** If a value is changed after disclosures that contradict the
  new value, further questions on that attribute are refused, and `budget`
  warns. That refusal does depend on the stored value; it is reachable only
  through the principal's own edit.
- **Signatures are accountability, not truth.** See the README.
- **Passphrase handling.** Read from a file or an environment variable; there
  is no interactive prompt yet. Prefer the file.
- **Non-Unix platforms** have no inter-process lock.
