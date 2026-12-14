package policy

// Template is the policy written by `attache init`. It must always load:
// TestTemplateLoads guards it.
const Template = `# attache.yaml — what other agents may learn about you, and how much.
#
# Commit this file. It is the reviewable boundary between your data and every
# agent that asks about it.
version: 1

principal: me
timezone: UTC

# Every attribute has a floor: the minimum number of values a counterparty
# must still consider possible, no matter how many questions it asks or how
# cleverly it chains them. A floor of 1 means the value may be disclosed.
attributes:
  dob:
    type: date
    min: 1900-01-01
    max: today
    floor: 365d          # never narrow a birth date below a year
  salary:
    type: int            # annual, in whole currency units
    min: 0
    max: 100000000
    floor: 500000        # never narrow below a 5 lakh band
  country:
    type: enum
    values: [IN, US, GB, DE, FR, IT, ES, NL, SE, IE, CA, AU, NZ, SG, JP, AE, BR, ZA]
    floor: 3             # at least three countries must remain possible
  licensed_driver:
    type: bool
    floor: 1             # fine to disclose outright

# Derived views are compiled onto their base attribute, so asking about age
# spends the dob budget.
derived:
  age:
    from: dob
    kind: age_years      # leap-day birthdays roll to 1 March

budget:
  # global: assume every counterparty shares notes (the safe default).
  # per_counterparty: track each one separately.
  scope: global

counterparties:
  airline-xyz:
    allow:
      - { attr: age, ops: [">="] }
      - { attr: country, ops: [in] }
  recruiter-bot:
    allow:
      - { attr: salary, ops: [between, ">="] }
  car-rental:
    allow:
      - { attr: age, ops: [">="] }
      - { attr: licensed_driver, ops: ["=="] }

answers:
  ttl: 10m               # signed answers expire after this

vault: ~/.attache/vault.enc      # encrypted (Argon2id + AES-256-GCM)
ledger: ~/.attache/ledger.jsonl  # hash-chained, signed, append-only
`
