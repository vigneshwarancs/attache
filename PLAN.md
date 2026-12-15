# Attaché — Implementation Plan

> **A disclosure broker for agent-to-agent traffic.** Other agents ask
> questions about you. Attaché answers *predicates* — never raw values — signs
> every answer, and tracks what each counterparty has cumulatively learned so
> that no sequence of individually-harmless questions can reconstruct the
> secret.

## Status

- **Phase 1 — done** (2026-12-14). Changes from the original plan, all
  deliberate:
  - The vault is **encrypted from v0.1** (Argon2id + AES-256-GCM, adds
    `golang.org/x/crypto`) and also holds the signing key.
  - Ledger records are **signed**, and the vault stores the **ledger head**, so
    rewriting or truncating the ledger is detected (the plan only had a hash
    chain).
  - Policy uses top-level `vault:` / `ledger:` paths and `answers.ttl`.
    Counterparty tokens move to Phase 3 with the HTTP API.
  - Added `init --state-dir` and `scripts/demo.sh`.
- **Phase 2 — done** (2026-12-14). `attache probe` drives the real broker on
  a throwaway vault/ledger with a synthetic secret and an adversary allowed
  every operator: bisection for dates/ints, halving for enums, a direct
  question for bools, then a guess and a narrow window after a refusal.
- **Phase 3 (HTTP + MCP)** — next.

Sibling to [Airlock](../airlock): Airlock governs what your agent sends to
**the model**; Attaché governs what your agent tells **other agents**.

---

## 1. Requirement summary

Build a single Go binary, `attache`, that:

1. Holds a **vault** of typed attributes about a principal (date of birth,
   salary, country, …).
2. Accepts **structured predicate questions** from named counterparties
   (`age >= 18`, `salary between 1200000 and 1800000`, `country in [DE, FR]`).
3. Answers only questions the **policy** allows that counterparty to ask.
4. Runs a **disclosure auditor** that refuses any question whose answer could
   narrow the counterparty's knowledge of an attribute below a declared
   **floor** — *and refuses in a way that itself leaks nothing*.
5. **Signs** every answer (Ed25519) so the counterparty has a non-repudiable,
   offline-verifiable claim.
6. Records every disclosure in a **hash-chained ledger**, which is also the
   single source of truth for the auditor's knowledge state.
7. Is reachable from the **CLI**, an **HTTP API**, and an **MCP server** (so
   real agents can query it), with A2A afterwards.

### What makes it exceptional

Prior art, stated up front: predicate gateways between agents
([arXiv 2608.30083](https://arxiv.org/pdf/2608.30083)) and inference-leakage
budgets for agents ([OCELOT, arXiv 2606.12341](https://arxiv.org/html/2606.12341))
exist as **research**. Simulatable auditing is classic database theory (2005).
As of 2026-12 we found no shipped tool that combines predicate-only answers,
secret-independent refusals, collusion-aware budgets, signed answers and a
replayable ledger for agent-to-agent traffic. That combination, made
runnable, is the contribution.

| Capability | Why it matters |
|---|---|
| **Cumulative inference control** | Per-question allowlists are not enough: `dob < 1995?`, `dob < 1993?`, `dob < 1994?` … binary-searches your birthday in ~16 questions. Attaché tracks the *feasible set* each counterparty can still believe, and enforces a floor on it. |
| **Simulatable auditing** | A naïve auditor that refuses "because the true answer would reveal too much" leaks the secret through the refusal itself. Attaché decides to refuse using only what the counterparty already knows — if *any* possible answer would breach the floor, it refuses. The decision is provably independent of the secret (Kenthapadi, Mishra & Nissim, 2005). This invariant is a property test, not a promise. |
| **Collusion-aware budgets** | Default scope is `global`: assume all counterparties share notes. Re-asking a question another party already got answered costs zero bits. |
| **Ledger *is* the state** | Knowledge state is rebuilt by replaying the tamper-evident ledger. Deleting the state file to reset budgets is impossible; editing the ledger breaks the chain and the broker fails closed. |
| **No LLM in the trust path** | Natural language is for agents; enforcement is deterministic set arithmetic over a tiny DSL. |
| **Live attack demo** | `attache probe` runs a binary-search adversary against your own vault and shows the floor holding — and, with `--no-audit`, shows how fast the naïve version falls. |

---

## 2. Core model (the important part)

### 2.1 Every attribute is a finite integer domain

| Type | Encoding | Example floor |
|---|---|---|
| `date` | days since 1970-01-01 (UTC) | `365d` — at least a year of uncertainty |
| `int` | integer (money in minor units) | `500000` — ±a salary band |
| `enum` | index into the declared value list | `3` — at least 3 countries remain |
| `bool` | `{0,1}` | floor `2` means never disclose; `1` means disclosable |

So one data structure — a sorted set of disjoint closed intervals over
`int64` (`IntervalSet`) — represents every attribute's domain, every
question's "true region", and every counterparty's knowledge.

### 2.2 Questions compile to regions

A question is `attr op literal` over one base attribute:

```
age >= 18                     →  dob ∈ [min, today − 18y]
dob < 1995-01-01              →  dob ∈ [min, 9130]
salary between 1.2M and 1.8M  →  salary ∈ [1200000, 1800000]
country in [DE, FR, IT]       →  country ∈ {idx(DE), idx(FR), idx(IT)}
```

Ops: `< <= > >= == != in between`. Derived views (`age` from `dob`) are
compiled to base-attribute regions **at question time**, so the ledger stores
the absolute region (`dob ≤ 2008-12-11`), not the relative one.

### 2.3 Knowledge and the audit decision

For each `(scope, attribute)` the broker holds `K` = the set of values the
counterparty still considers possible (initially the whole domain).

For question region `Q`:

```
yes = K ∩ Q          no = K \ Q
refuse  if  (|yes| > 0 and |yes| < floor)  or  (|no| > 0 and |no| < floor)
else    answer = (secret ∈ Q);  K ← (answer ? yes : no)
```

The refusal test reads only `K`, `Q` and `floor` — never the secret. That is
the simulatable-auditing guarantee. Empty branches are fine (that answer is
impossible, so the counterparty learns nothing new).

Reported alongside each answer, for humans: `bits = log2(|K_before| / |K_after|)`
under a uniform prior. **Enforcement is on set size, not bits**, so the
guarantee ("they cannot narrow it below N possible values") does not depend on
the prior.

### 2.4 Signed answer envelope

```json
{
  "v": 1,
  "issuer_key": "ed25519:…",
  "principal": "vignesh",
  "counterparty": "airline-xyz",
  "question": "age >= 18",
  "region": "dob <= 2008-12-11",
  "answer": true,
  "nonce": "<supplied by the counterparty — anti-replay>",
  "issued_at": "2026-12-11T18:00:00Z",
  "expires_at": "2026-12-11T18:10:00Z",
  "ledger_seq": 42,
  "sig": "…"
}
```

Canonical encoding = `encoding/json` of a fixed-order struct, signature over
those bytes. `attache verify-answer answer.json --key <pub>` checks it offline.

**Honest scope:** in v0.1 a signature is *accountability* (a signed,
logged claim the principal cannot later deny), not *proof* that the predicate
holds over issuer-certified data. Binding to issuer credentials needs BBS+ or
ZK proofs — roadmap, stated plainly in the README.

---

## 3. Policy (YAML, committed to git)

```yaml
version: 1
principal: vignesh
listen: 127.0.0.1:4466
timezone: UTC

attributes:
  dob:     { type: date, min: 1900-01-01, max: today, floor: 365d }
  salary:  { type: int,  min: 0, max: 100000000, floor: 500000 }
  country: { type: enum, values: [IN, US, DE, FR, GB, ...], floor: 3 }

derived:
  age: { from: dob, kind: age_years }   # leap-day birthdays roll to 1 March

budget:
  scope: global          # global (assume collusion) | per_counterparty

counterparties:
  airline-xyz:
    token_sha256: "…"    # bearer token, stored hashed
    allow:
      - { attr: age,     ops: [">="] }
      - { attr: country, ops: [in] }
  recruiter-bot:
    token_sha256: "…"
    allow:
      - { attr: salary,  ops: [between] }

ledger:
  path: ~/.attache/ledger.jsonl
```

Strict like Airlock: unknown attribute, op or counterparty is a **startup
error**; unknown counterparty at runtime is denied; the policy owns what it
declares (no silent defaults merged in).

Vault values live separately in `~/.attache/vault.json` (mode 0600), never in
the policy file.

---

## 4. Repository layout and why each file exists

Mirrors Airlock's conventions: `cmd/` + `internal/`, stdlib-first, one dep
(`gopkg.in/yaml.v3`), Makefile, multi-stage Dockerfile, CI on Go 1.21 + 1.23.

| Path | Responsibility |
|---|---|
| `go.mod` | `github.com/vigneshwarancs/attache`, go 1.21, yaml.v3 only |
| `cmd/attache/main.go` | Subcommand dispatch + usage (same style as Airlock) |
| `cmd/attache/ask.go` | `ask`, `budget`, `vault set/show` commands |
| `cmd/attache/probe.go` | Binary-search adversary demo (`--no-audit` for contrast) |
| `cmd/attache/serve.go` | `serve` (HTTP) and `mcp` (stdio) entrypoints |
| `cmd/attache/log.go` | `log tail`, `log show`, `verify`, `verify-answer` |
| `internal/interval/` | `IntervalSet`: normalize, intersect, subtract, size (overflow-safe). Pure, heavily tested. |
| `internal/predicate/` | DSL lexer/parser → `Question{Attr, Op, Literal}`; compile to base-attribute region incl. `age_years` |
| `internal/vault/` | Typed attribute values; load/save 0600 JSON; encode to domain ints |
| `internal/policy/` | YAML schema, strict validation, allowlist check, `template.go` for `init` |
| `internal/knowledge/` | Per-scope feasible sets; `Decide(K, Q, floor)`; `Apply`; rebuild from ledger replay |
| `internal/sign/` | Ed25519 key create/load (0600), canonical envelope, sign, verify |
| `internal/ledger/` | Hash-chained JSONL — adapted from Airlock with a disclosure `Event` |
| `internal/broker/` | The one code path: authz → parse → compile → audit → answer → sign → ledger append. Holds the mutex that makes audit+append atomic. |
| `internal/server/` | Thin HTTP handler (`POST /v1/ask`, `GET /v1/pubkey`) and MCP stdio server exposing tool `ask_about_principal` |
| `Makefile`, `Dockerfile`, `.github/workflows/ci.yml` | Same targets as Airlock: `check`, `test`, `docker-test`, `demo` |
| `README.md`, `docs/threat-model.md` | Product story, real captured output, honest limits |

Handlers and MCP adapters stay thin; every decision lives in `broker`.

---

## 5. Phases

### Phase 1 — Core engine + CLI (MVP)
`interval`, `predicate`, `vault`, `policy`, `knowledge`, `sign`, `ledger`,
`broker`; commands `init`, `vault set/show`, `ask`, `budget`, `log`,
`verify`, `verify-answer`.

**Done when:**
```console
$ attache ask --as airline-xyz 'age >= 18'
TRUE   age >= 18   (dob ≤ 2008-12-11)   0.31 bits   signed → answer-42.json

$ attache ask --as airline-xyz 'dob == 1994-03-02'
REFUSED  op "==" not allowed for airline-xyz on dob
```

### Phase 2 — The attack demo
`attache probe dob --as mallory` (mallory gets a permissive allowlist in the
demo policy). Prints the transcript, the shrinking window, the refusal, and
the final residual uncertainty. `--no-audit` runs the same adversary against
an allowlist-only broker and shows it recovering the exact date.

### Phase 3 — Agents can call it
HTTP API with per-counterparty bearer tokens; MCP stdio server
(`attache mcp --as <counterparty>`); captured transcript of a real agent
asking via MCP for the README.

### Phase 4 — Polish & ship
README with mermaid diagrams + real output, threat model, CI, Docker,
benchmarks for `Decide` and replay. Then A2A agent card / skill as v0.2.

---

## 6. Tests

Table-driven, matching Airlock's style. Run via `make test` (local Go 1.21 is
installed) and `make docker-test` once Docker Desktop is running.

| Package | Key tests |
|---|---|
| `interval` | normalize/merge adjacency; intersect/subtract against a brute-force bitset oracle on random small domains; size near `math.MaxInt64` |
| `predicate` | every op × type; malformed input; unknown attr; enum value not in domain; `between` with reversed bounds; **leap-day ages** (born 2008-02-29, asked on 2026-02-28 and 2026-03-01); timezone boundary at midnight |
| `knowledge` | **`TestRefusalIsIndependentOfSecret`** — for random K, Q and every secret s ∈ K, `Decide` returns the same verdict (the core guarantee); floor never breached across random question sequences; repeated question costs 0 bits; global vs per-counterparty scope |
| `broker` | unknown counterparty denied; disallowed op denied; refused question not ledgered as a disclosure (but logged as a refusal); concurrent asks serialized (`-race`) |
| `ledger` | chain verifies; one-byte edit detected; **replay reproduces identical knowledge state**; broken chain → broker refuses to start |
| `sign` | round trip; tampered field fails; wrong key fails; expired envelope fails |
| `cmd` | probe demo: audited run never narrows below floor; unaudited run recovers the secret |
| CI smoke | `init` → `vault set` → `ask` → `verify-answer` → `verify` |

---

## 7. Edge cases & decisions

- **Time moves.** `age >= 18` becomes true on a birthday; regions are stored
  absolute, so old answers stay correct facts about `dob`. Domain `max: today`
  grows daily; floors are absolute counts so this cannot weaken them.
- **Leap-day birthdays** roll to 1 March in non-leap years (UK convention).
  Configurable later; documented and tested now.
- **Vault value changed** after disclosures: knowledge sets are kept (they
  describe what was *said*); `attache budget` warns if the new value lies
  outside a counterparty's feasible set.
- **Refusals are logged** (who, what, why) but do not change knowledge.
- **Replay/nonce:** nonces are echoed and signed; the broker does not track
  them — replay protection is the verifier's job, as with any signed token.
- **Atomicity:** audit + answer + ledger append happen under one mutex; if the
  append fails, the answer is not returned (fail closed).

---

## 8. Risks, assumptions, honest limits

**Assumptions**
- Same constraints as Airlock: Go 1.21 compatible, stdlib + `yaml.v3` only.
- Single principal per instance in v0.1.
- New public GitHub repo `vigneshwarancs/attache`, Apache-2.0 — created only
  when you approve the push.

**Out of scope for v0.1 (said plainly in the README)**
- **Cross-attribute inference.** Floors are per attribute. `zip + dob + gender`
  re-identification is a joint-distribution problem; v0.1 does not model it.
- **Issuer-backed proofs.** Signatures give accountability, not cryptographic
  proof the predicate is true (BBS+/ZK is roadmap).
- **Prior knowledge.** The floor bounds what answers reveal; it cannot stop a
  counterparty that already knew your birthday.
- **Sybil counterparties** in `per_counterparty` scope can pool budgets —
  which is exactly why `global` is the default.
- **Vault at rest** is a 0600 file in v0.1, not encrypted. Encryption
  (Argon2id + AES-GCM, adding `golang.org/x/crypto`) is a v0.2 decision.

**Risks**
- DSL design is the API surface — getting it wrong is costly. Mitigation:
  keep it tiny (single attribute, one op) and versioned (`v: 1`).
- Global scope may feel restrictive in practice. Mitigation: `attache budget`
  shows remaining headroom per attribute so it is never a mystery.
