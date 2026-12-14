# Attaché

**A disclosure broker for agent-to-agent traffic.** Other agents ask questions
about you. Attaché answers *predicates* — never raw values — signs every
answer, and tracks what every counterparty has cumulatively learned, so that
no sequence of individually harmless questions can reconstruct your data.

[![ci](https://github.com/vigneshwarancs/attache/actions/workflows/ci.yml/badge.svg)](https://github.com/vigneshwarancs/attache/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.21+-00ADD8?logo=go)](https://go.dev)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Status](https://img.shields.io/badge/status-alpha-orange)](#roadmap)

Sibling to [Airlock](https://github.com/vigneshwarancs/airlock). Airlock
governs what your agent sends to **the model**. Attaché governs what your
agent tells **other agents**.

---

## The problem

Agents increasingly talk to agents: your travel agent to an airline's agent,
your HR agent to a vendor's, your assistant to a landlord's screening bot.
Each one asks for raw data — date of birth, salary, address — when what it
actually needs is one bit:

```
Airline agent:  "What is the passenger's date of birth?"
What it needs:  "Is the passenger over 18?"
```

Answering the predicate instead of the value is the obvious fix. It is also
**not enough**, and this is the part almost every design gets wrong:

```
dob < 1995-01-01?   yes
dob < 1960-01-01?   no
dob < 1977-07-02?   no
dob < 1986-04-02?   no
…                   ← every question is a harmless yes/no
```

Sixteen innocent-looking questions binary-search a birth date out of a
126-year range. A per-question allowlist approves every one of them.
Attaché's test suite runs exactly this attack against an allowlist-only
configuration and recovers the exact date in ≤ 17 questions; against the
default policy, the same attacker is stopped with at least a year of
uncertainty left (`TestBinarySearchAttackHitsFloor`).

## What it does

| | |
|---|---|
| 🎯 **Answers predicates, not values** | `age >= 18`, `salary between 1200000 and 1800000`, `country in [DE, FR, IT]`. The raw value never leaves the vault. |
| 📉 **Enforces a floor on cumulative knowledge** | Every attribute declares a floor — "never narrow my birth date below 365 days" — and no sequence of questions can cross it. |
| 🙊 **Refuses without leaking** | A refusal is decided from what the asker already knows, never from your secret, so "refused" carries no information. [Why this matters ↓](#the-subtle-part-refusals-leak) |
| 🤝 **Assumes counterparties collude** | By default every counterparty draws from one pool. What the airline learned counts against the hotel. |
| ✍️ **Signs every answer** | Ed25519 envelopes bound to the question, the counterparty, a nonce and an expiry. Verifiable offline. |
| 📜 **Keeps a ledger it cannot forget** | Hash-chained, signed, append-only — and it *is* the budget state, so deleting or truncating it is detected, not a reset. |
| 🔐 **Encrypts the vault** | Argon2id + AES-256-GCM, with the KDF parameters authenticated so they cannot be downgraded. |

There is no LLM in the enforcement path. Natural language is for the agents
on either side; Attaché's decisions are exact set arithmetic over a tiny,
auditable question language.

---

## Quickstart

```bash
go install github.com/vigneshwarancs/attache/cmd/attache@latest

printf '%s' 'a long passphrase you will remember' > ~/.attache-pass
chmod 600 ~/.attache-pass
export ATTACHE_PASSPHRASE_FILE=~/.attache-pass

attache init                        # writes ./attache.yaml and the encrypted vault
attache vault set dob 1994-03-02
attache vault set country IN
attache vault set salary 1500000
```

Or run the whole demo in a throwaway directory: `make demo`.

### A session, for real

Everything below is unedited output from `scripts/demo.sh`.

The airline needs to know you are an adult. It learns exactly that:

```console
$ attache ask --as airline-xyz 'age >= 18' --nonce flight-7731 --out answer.json
TRUE     age >= 18
         learned    dob <= 2008-12-14
         cost       0.22 bits
         remaining  39795 days possible (floor 365 days)
         signed  →  answer.json (ledger seq 1)
```

A second counterparty asking the same thing learns nothing new, and the
budget knows it:

```console
$ attache ask --as car-rental 'age >= 18'
TRUE     age >= 18
         learned    dob <= 2008-12-14
         cost       0.00 bits
```

The country floor is three. A four-country region is fine; a two-country
region would let a "yes" pin you to one of two, so it is refused — whatever
your actual country is:

```console
$ attache ask --as airline-xyz 'country in [IN, US, GB, DE]'
TRUE     country in [IN, US, GB, DE]
         learned    country in [IN, US, GB, DE]
         cost       2.17 bits
         remaining  4 values possible (floor 3 values)

$ attache ask --as airline-xyz 'country in [IN, US]'
REFUSED  country in [IN, US]
         a yes would leave 2 values possible, below the floor of 3 values
```

The recruiter can learn your salary band, but not narrow it further:

```console
$ attache ask --as recruiter-bot 'salary between 1200000 and 1800000'
TRUE     salary between 1200000 and 1800000
         cost       7.38 bits
         remaining  600001 values possible (floor 500000 values)

$ attache ask --as recruiter-bot 'salary between 1400000 and 1600000'
REFUSED  salary between 1400000 and 1600000
         a yes would leave 200001 values possible, below the floor of 500000 values
```

And questions outside the policy are refused before any of that:

```console
$ attache ask --as airline-xyz 'dob == 1994-03-02'
REFUSED  dob == 1994-03-02
         not allowed: airline-xyz may not ask about dob
```

Then audit it:

```console
$ attache budget
scope: global (all counterparties pooled)

ATTRIBUTE        FLOOR          STILL POSSIBLE  HEADROOM       DISCLOSED  KNOWN
country          3 values       4 values        1 value        2.17 bits  country in [IN, US, GB, DE]
dob              365 days       39795 days      39430 days     0.22 bits  dob <= 2008-12-14
licensed_driver  1 value        2 values        1 value        0.00 bits  nothing
salary           500000 values  600001 values   100001 values  7.38 bits  salary between 1200000 and 1800000

$ attache verify
ledger intact: 7 record(s), hash chain unbroken, all signatures valid
```

The airline verifies its answer offline, pinning your public key:

```console
$ attache verify-answer answer.json
VALID    age >= 18 → true
         principal me, for airline-xyz
         issued 2026-12-14T18:00:51Z, expires 2026-12-14T18:10:51Z, ledger seq 1
         nonce flight-7731
```

---

## How it works

### Every attribute is a set of integers

Dates are days since 1970, amounts are integers, enums are indexes, booleans
are 0/1. So one data structure — a sorted set of disjoint intervals — represents
an attribute's domain, the region a question selects, and everything a
counterparty could still believe. The auditor is intersection, subtraction
and counting on those sets; nothing heuristic.

```mermaid
flowchart LR
    Q["question<br/><code>age >= 18</code>"] --> P["parse<br/>one attribute, one operator"]
    P --> A{"policy allows<br/>this counterparty<br/>this attr + op?"}
    A -->|no| R1["refuse + log"]
    A -->|yes| C["compile to a region<br/>of the base attribute<br/><code>dob ≤ 2008-12-14</code>"]
    C --> D{"audit<br/>K ∩ Q and K \ Q<br/>both ≥ floor?"}
    D -->|no| R2["refuse + log<br/><i>secret never consulted</i>"]
    D -->|yes| ANS["answer = secret ∈ Q"]
    ANS --> L["append to signed ledger<br/>K ← K ∩ constraint"]
    L --> S["sign envelope<br/>Ed25519"]

    style R1 fill:#ffe9e9,stroke:#cf222e
    style R2 fill:#ffe9e9,stroke:#cf222e
    style S fill:#e9f7ef,stroke:#1a7f37
```

Derived attributes compile onto their base: `age >= 18` becomes a region of
`dob`, so asking about age spends the date-of-birth budget. Regions are
stored as absolute dates, so an answer given today stays a correct fact
tomorrow. Leap-day birthdays turn over on 1 March in non-leap years, tested
against an independent reference for every birth date across several years.

### The audit rule

For a counterparty with knowledge `K` (the values it still considers
possible) asking a question that selects region `Q`:

```
yes = K ∩ Q            no = K \ Q
refuse  if  either non-empty branch has fewer than `floor` values
else    answer truthfully, and K ← the branch the answer selects
```

Empty branches are fine: an answer the asker already knows is impossible
reveals nothing.

### The subtle part: refusals leak

The obvious auditor checks the *true* answer: "if I say yes, would that reveal
too much?" That auditor is broken. If it refuses only when the true answer is
yes, then **a refusal means yes**, and the attacker just learned the thing the
refusal was meant to protect.

Attaché's rule never reads the secret — it checks both possible answers — so a
refusal is something the asker could have predicted from what it already
knew. This is *simulatable auditing* (Kenthapadi, Mishra & Nissim, PODS 2005),
and the test suite enforces it exhaustively rather than by argument:
`TestRefusalsAreIndependentOfSecret` runs the same adversarial sequence
against every possible secret and fails if two secrets with identical
transcripts ever diverge on *whether* a question is answered.

Here is that test catching the naive auditor, swapped in as a deliberate
mutation during development:

```console
--- FAIL: TestRefusalsAreIndependentOfSecret (9.30s)
    broker_test.go:142: secrets 12 and 14 share a transcript up to question 6
    ("x between 10 and 13") but then diverge on whether it is answered:
          refused: a yes would leave 2 values possible, below the floor of 6 values
          answered false
```

Secret 12 is in the range and was refused; secret 14 is not and was answered.
To the asker, "refused" would have meant "yes".

### The ledger is the state

```mermaid
flowchart LR
    V["vault (encrypted)<br/>values · signing key · <b>ledger head</b>"]
    L["ledger.jsonl<br/>hash-chained · each record signed"]
    K["knowledge state<br/>rebuilt by replay on every start"]

    L -->|"replay constraints"| K
    V -->|"head must match"| L
    L -.->|"edit a record"| X1["chain + signature break<br/>→ refuse to start"]
    L -.->|"truncate / delete"| X2["head mismatch<br/>→ refuse to start"]

    style X1 fill:#ffe9e9,stroke:#cf222e
    style X2 fill:#ffe9e9,stroke:#cf222e
```

There is no separate budget file to delete. Knowledge is rebuilt from the
ledger at every start, after checking that:

- every record's hash chains to the previous one,
- every record is signed by the vault's key (so the chain cannot be
  recomputed by someone who can edit the file but lacks the passphrase), and
- the chain ends where the encrypted vault says it does (so dropping the most
  recent disclosures is detected).

Any failure is fail-closed: the broker will not answer with a forgotten
budget. If a crash lands between the ledger append and the vault update, the
extra records are validly signed and are adopted — over-counting what
someone knows is the safe direction.

---

## Policy

The policy is YAML you commit. It declares what exists, who may ask what,
and how much may ever be learned. Unknown keys, attributes, operators and
counterparties are load errors, never silent defaults.

```yaml
version: 1
principal: me
timezone: UTC

attributes:
  dob:     { type: date, min: 1900-01-01, max: today, floor: 365d }
  salary:  { type: int,  min: 0, max: 100000000, floor: 500000 }
  country: { type: enum, values: [IN, US, GB, DE, FR, ...], floor: 3 }
  licensed_driver: { type: bool, floor: 1 }   # 1 = may be disclosed outright

derived:
  age: { from: dob, kind: age_years }

budget:
  scope: global          # or per_counterparty, if they genuinely cannot collude

counterparties:
  airline-xyz:
    allow:
      - { attr: age, ops: [">="] }
      - { attr: country, ops: [in] }
  recruiter-bot:
    allow:
      - { attr: salary, ops: [between, ">="] }

answers:
  ttl: 10m

vault: ~/.attache/vault.enc
ledger: ~/.attache/ledger.jsonl
```

The question language: `<attribute> <op> <value>` with `< <= > >= == !=`,
plus `in [a, b, c]` and `between a and b`. One attribute per question, by
design — it is the surface the auditor reasons about exactly.

---

## Threat model

See [`docs/threat-model.md`](docs/threat-model.md) for the full version.

**Attaché defends against:**

- **Over-asking** — a counterparty requesting a raw value when a predicate would do.
- **Reconstruction** — chaining permitted questions to recover a value (binary search, window shrinking, set elimination).
- **Collusion** — several counterparties pooling what each learned (global scope).
- **Refusal leakage** — inferring the secret from *which* questions get refused.
- **Repudiation** — "we never told you that": every answer is signed and logged.
- **Budget resets** — editing, truncating or deleting the ledger.
- **Offline vault theft** — values and keys are encrypted with a memory-hard KDF.

**Attaché does not defend against, today:**

- **Cross-attribute inference.** Floors are per attribute. Postcode + birth date + gender together can re-identify someone even if each stays above its floor. Joint floors are on the roadmap.
- **Prior knowledge.** The floor bounds what *answers* reveal. It cannot help if a counterparty already knows your birthday from somewhere else.
- **Lying principals.** A signature means *you asserted this*, accountably — not that it is true. Binding answers to issuer-certified credentials needs BBS+ or zero-knowledge proofs (roadmap).
- **Snapshot rollback by someone on your machine.** Restoring an older copy of *both* the vault and the ledger resets the budget to that point. Preventing it needs a monotonic counter outside the filesystem (TPM, remote witness).
- **Malware running as you.** It can read the passphrase file.

---

## Prior art, honestly

Predicate gateways between agents
([arXiv 2608.30083](https://arxiv.org/pdf/2608.30083)) and inference-leakage
budgets for agents ([OCELOT, arXiv 2606.12341](https://arxiv.org/html/2606.12341))
exist as research. Simulatable auditing is database theory from 2005. As of
December 2026 we found no shipped tool combining predicate-only answers,
secret-independent refusals, collusion-aware budgets, signed answers and a
replayable ledger for agent-to-agent traffic. That combination, runnable and
tested, is what Attaché contributes. If you know of one, please open an issue.

---

## Development

```bash
make check        # gofmt, vet, tests with -race
make demo         # end-to-end demo in a temp dir
make docker-test  # the same tests inside the build image
```

Two dependencies, both from the Go project or long-standing: `gopkg.in/yaml.v3`
(policy parsing) and `golang.org/x/crypto` (Argon2id). Everything else is the
standard library.

| Package | Responsibility |
|---|---|
| `internal/interval` | Finite int64 sets as disjoint intervals; checked against a brute-force oracle |
| `internal/schema` | Attribute types, encodings, dates, birthdays |
| `internal/predicate` | Question language: parse, canonicalize, compile to regions |
| `internal/policy` | Strict YAML policy loading |
| `internal/knowledge` | The audit decision and per-scope knowledge |
| `internal/vault` | Encrypted storage of values, key and ledger head |
| `internal/ledger` | Hash-chained, signed, append-only log |
| `internal/sign` | Answer envelopes |
| `internal/broker` | The one path every question takes |

## Roadmap

- **v0.1 (this release)** — engine, CLI, encrypted vault, signed answers and ledger.
- **v0.2** — `attache probe`: run the binary-search adversary against your own policy and watch the floor hold; HTTP API with per-counterparty tokens; MCP server so real agents can ask.
- **v0.3** — A2A agent card and skill; joint floors across attributes.
- **Later** — issuer-bound answers (BBS+ / ZK predicate proofs); remote witness for rollback protection.

## License

Apache-2.0
