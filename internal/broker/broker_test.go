package broker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vigneshwarancs/attache/internal/ledger"
	"github.com/vigneshwarancs/attache/internal/policy"
	"github.com/vigneshwarancs/attache/internal/schema"
	"github.com/vigneshwarancs/attache/internal/sign"
	"github.com/vigneshwarancs/attache/internal/vault"
)

var (
	pass     = []byte("correct horse battery staple")
	fastKDF  = vault.KDF{Time: 1, MemoryKiB: 64, Threads: 1}
	testNow  = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	fixedNow = func() time.Time { return testNow }
)

const basePolicy = `
version: 1
principal: me
attributes:
  dob:     { type: date, min: 1900-01-01, max: today, floor: %s }
  x:       { type: int, min: 0, max: 47, floor: 6 }
  country: { type: enum, values: [IN, US, DE, FR, GB], floor: 2 }
derived:
  age: { from: dob, kind: age_years }
budget: { scope: %s }
counterparties:
  airline:
    allow:
      - { attr: age, ops: [">="] }
      - { attr: country, ops: [in, "=="] }
  hotel:
    allow:
      - { attr: age, ops: [">="] }
      - { attr: country, ops: [in] }
  mallory:
    allow:
      - { attr: dob, ops: ["<", "<=", ">", ">=", "==", between] }
      - { attr: x, ops: ["<", "<=", ">", ">=", "==", "!=", in, between] }
vault: %s
ledger: %s
`

type fixture struct {
	dir string
	pol *policy.Policy
}

func newFixture(t *testing.T, floor, scope string) *fixture {
	t.Helper()
	dir := t.TempDir()
	src := fmt.Sprintf(basePolicy, floor, scope, filepath.Join(dir, "vault.enc"), filepath.Join(dir, "ledger.jsonl"))
	pol, err := policy.Parse([]byte(src), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Create(pol.VaultPath, pass, fastKDF); err != nil {
		t.Fatal(err)
	}
	return &fixture{dir: dir, pol: pol}
}

func (f *fixture) open(t *testing.T) *Broker {
	t.Helper()
	b, err := Open(f.pol, pass, Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *fixture) openWith(t *testing.T, vals map[string]string) *Broker {
	t.Helper()
	b := f.open(t)
	for k, v := range vals {
		if err := b.SetValue(k, v); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func ask(t *testing.T, b *Broker, cp, q string) Result {
	t.Helper()
	r, err := b.Ask(Request{Counterparty: cp, Question: q})
	if err != nil {
		t.Fatalf("Ask(%s, %q): %v", cp, q, err)
	}
	return r
}

// TestRefusalsAreIndependentOfSecret is the core guarantee, checked
// exhaustively: for every possible secret, run the same adversarial question
// sequence. Whenever two secrets have produced identical transcripts so far,
// the next decision to refuse — and its stated reason — must be identical
// too. A refusal that depended on the secret would show up as two secrets
// diverging on answered-vs-refused.
//
// It then checks the floor end to end: every final transcript must be
// consistent with at least `floor` different secrets.
func TestRefusalsAreIndependentOfSecret(t *testing.T) {
	questions := []string{
		"x < 24", "x < 12", "x < 6", "x < 3", "x == 7", "x in [1, 2, 3]",
		"x between 10 and 13", "x >= 40", "x != 20", "x < 30", "x < 27",
		"x in [0, 5, 10, 15, 20, 25, 30, 35, 40, 45]", "x <= 35", "x > 44",
		"x between 18 and 29", "x < 21", "x < 33", "x in [6, 7, 8, 9, 10, 11]",
	}
	const domain = 48
	transcripts := make([][]string, domain)
	for s := 0; s < domain; s++ {
		f := newFixture(t, "1", policy.ScopeGlobal)
		b := f.openWith(t, map[string]string{"x": fmt.Sprint(s)})
		for _, q := range questions {
			r := ask(t, b, "mallory", q)
			entry := "refused: " + r.Reason
			if r.Answered {
				entry = fmt.Sprintf("answered %t", r.Answer)
			}
			transcripts[s] = append(transcripts[s], entry)
		}
		b.Close()
	}

	for s := 0; s < domain; s++ {
		for u := s + 1; u < domain; u++ {
			for i := range questions {
				a, c := transcripts[s][i], transcripts[u][i]
				if a == c {
					continue
				}
				if !strings.HasPrefix(a, "answered") || !strings.HasPrefix(c, "answered") {
					t.Fatalf("secrets %d and %d share a transcript up to question %d (%q) but then diverge on whether it is answered:\n  %s\n  %s",
						s, u, i, questions[i], a, c)
				}
				break // transcripts now differ in an answer; later steps may legitimately differ
			}
		}
	}

	classes := map[string]int{}
	for s := 0; s < domain; s++ {
		classes[strings.Join(transcripts[s], "|")]++
	}
	for tr, n := range classes {
		if n < 6 {
			t.Errorf("a transcript is consistent with only %d secrets (floor 6): %s", n, tr)
		}
	}
	refusals := 0
	for _, e := range transcripts[0] {
		if strings.HasPrefix(e, "refused") {
			refusals++
		}
	}
	if refusals == 0 {
		t.Fatal("the question sequence never triggered a refusal; the test is not exercising the auditor")
	}
}

// binarySearch is the adversary from the README: halve the window with
// "dob < mid" until refused or the window is one day.
func binarySearch(t *testing.T, b *Broker) (lo, hi int64, asked int) {
	lo, _ = schema.ParseDate("1900-01-01")
	hi = b.Schema().Today(testNow)
	for lo < hi {
		mid := lo + (hi-lo+1)/2
		r := ask(t, b, "mallory", "dob < "+schema.FormatDate(mid))
		asked++
		if !r.Answered {
			break
		}
		if r.Answer {
			hi = mid - 1
		} else {
			lo = mid
		}
	}
	return lo, hi, asked
}

func TestBinarySearchAttackHitsFloor(t *testing.T) {
	secret, _ := schema.ParseDate("1994-03-02")

	f := newFixture(t, "365d", policy.ScopeGlobal)
	b := f.openWith(t, map[string]string{"dob": "1994-03-02"})
	defer b.Close()
	lo, hi, _ := binarySearch(t, b)
	if width := hi - lo + 1; width < 365 {
		t.Fatalf("attacker narrowed dob to %d days, below the 365-day floor", width)
	}
	if secret < lo || secret > hi {
		t.Fatalf("window [%s, %s] excludes the true dob", schema.FormatDate(lo), schema.FormatDate(hi))
	}

	// The same attack against an allowlist-only broker (floor 1) recovers
	// the exact date. This is why per-question allowlists are not enough.
	naive := newFixture(t, "1", policy.ScopeGlobal)
	nb := naive.openWith(t, map[string]string{"dob": "1994-03-02"})
	defer nb.Close()
	lo, hi, asked := binarySearch(t, nb)
	if lo != secret || hi != secret {
		t.Fatalf("naive broker: window [%s, %s] after %d questions", schema.FormatDate(lo), schema.FormatDate(hi), asked)
	}
	if asked > 17 {
		t.Fatalf("naive broker took %d questions; expected ~16", asked)
	}
}

func TestGlobalScopePoolsCounterparties(t *testing.T) {
	for _, tt := range []struct {
		scope       string
		hotelRefuse bool
	}{
		{policy.ScopeGlobal, true},
		{policy.ScopePerCounterparty, false},
	} {
		t.Run(tt.scope, func(t *testing.T) {
			f := newFixture(t, "1", tt.scope)
			b := f.openWith(t, map[string]string{"country": "IN"})
			defer b.Close()

			// airline learns country ∈ {IN, US, DE} (3 left, floor 2).
			if r := ask(t, b, "airline", "country in [IN, US, DE]"); !r.Answered || !r.Answer {
				t.Fatalf("airline: %+v", r)
			}
			// hotel's question alone is fine, but combined with what airline
			// learned it would pin the country down to one value.
			r := ask(t, b, "hotel", "country in [IN, FR, GB]")
			if r.Answered == tt.hotelRefuse {
				t.Fatalf("hotel answered=%t, want refused=%t (%s)", r.Answered, tt.hotelRefuse, r.Reason)
			}
		})
	}
}

func TestRepeatedQuestionCostsNothing(t *testing.T) {
	f := newFixture(t, "365d", policy.ScopeGlobal)
	b := f.openWith(t, map[string]string{"dob": "1994-03-02"})
	defer b.Close()
	first := ask(t, b, "airline", "age >= 18")
	if first.Bits <= 0 {
		t.Fatalf("first answer should cost something: %+v", first)
	}
	again := ask(t, b, "hotel", "age >= 18")
	if !again.Answered || again.Bits != 0 {
		t.Fatalf("a question already answered for the pool should cost 0 bits: %+v", again)
	}
}

func TestReplayRestoresKnowledge(t *testing.T) {
	f := newFixture(t, "6", policy.ScopeGlobal)
	b := f.openWith(t, map[string]string{"x": "10"})
	ask(t, b, "mallory", "x < 24")
	ask(t, b, "mallory", "x < 12")
	before, _ := b.Budget("")
	b.Close()

	b = f.open(t)
	defer b.Close()
	after, _ := b.Budget("")
	for i := range before {
		if before[i].Remaining != after[i].Remaining || before[i].Known != after[i].Known {
			t.Fatalf("%s: before restart %d (%s), after %d (%s)", before[i].Attr,
				before[i].Remaining, before[i].Known, after[i].Remaining, after[i].Known)
		}
	}
	// Knowledge is x ∈ [0, 11]: 12 values. Splitting at 6 leaves 6 — allowed;
	// splitting at 3 would leave 3 — must still be refused after restart.
	if r := ask(t, b, "mallory", "x < 3"); r.Answered {
		t.Fatalf("restart forgot the budget: %+v", r)
	}
}

func TestLedgerTamperingFailsClosed(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(t *testing.T, path string)
		want   string
	}{
		{"truncated", func(t *testing.T, path string) {
			b, _ := os.ReadFile(path)
			lines := strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
			os.WriteFile(path, []byte(strings.Join(lines[:len(lines)-1], "")), 0o600)
		}, "truncated"},
		{"deleted", func(t *testing.T, path string) { os.Remove(path) }, "truncated"},
		{"edited", func(t *testing.T, path string) {
			b, _ := os.ReadFile(path)
			os.WriteFile(path, []byte(strings.Replace(string(b), `"answer":true`, `"answer":false`, 1)), 0o600)
		}, "failed verification"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, "6", policy.ScopeGlobal)
			b := f.openWith(t, map[string]string{"x": "10"})
			ask(t, b, "mallory", "x < 24")
			ask(t, b, "mallory", "x < 12")
			b.Close()

			tt.mutate(t, f.pol.LedgerPath)
			_, err := Open(f.pol, pass, Options{Now: fixedNow})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Open after tampering = %v, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestRecordsPastHeadAreAdopted(t *testing.T) {
	// Simulates a crash between ledger append and vault save: the vault's
	// head lags the ledger. The extra records are signed by our key, so they
	// are adopted — and their disclosures still count.
	f := newFixture(t, "6", policy.ScopeGlobal)
	b := f.openWith(t, map[string]string{"x": "10"})
	ask(t, b, "mallory", "x < 24")
	b.Close()
	stale, _ := os.ReadFile(f.pol.VaultPath)

	b = f.open(t)
	ask(t, b, "mallory", "x < 12")
	b.Close()
	os.WriteFile(f.pol.VaultPath, stale, 0o600)

	b = f.open(t)
	defer b.Close()
	lines, _ := b.Budget("")
	for _, l := range lines {
		if l.Attr == "x" && l.Remaining != 12 {
			t.Fatalf("x remaining = %d, want 12 (both answers counted)", l.Remaining)
		}
	}
}

func TestAuthorizationAndRefusalsAreLogged(t *testing.T) {
	f := newFixture(t, "365d", policy.ScopeGlobal)
	b := f.openWith(t, map[string]string{"dob": "1994-03-02", "country": "IN"})
	defer b.Close()

	cases := []struct{ cp, q, reason string }{
		{"stranger", "age >= 18", "unknown counterparty"},
		{"airline", "dob < 2000-01-01", "may not ask about dob"},
		{"hotel", "country == IN", "operator == is not allowed"},
		{"airline", "age >= ", "could not parse"},
		{"airline", "age >= 300", "outside 0..200"},
		{"mallory", "x < 10", "no value is set for x"},
	}
	for _, c := range cases {
		r := ask(t, b, c.cp, c.q)
		if r.Answered || !strings.Contains(r.Reason, c.reason) {
			t.Errorf("%s %q: answered=%t reason=%q, want refusal containing %q", c.cp, c.q, r.Answered, r.Reason, c.reason)
		}
		if r.Envelope != nil {
			t.Errorf("%s %q: refusal carried a signed envelope", c.cp, c.q)
		}
	}

	recs, err := ledger.Read(f.pol.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != len(cases) {
		t.Fatalf("ledger has %d records, want %d", len(recs), len(cases))
	}
	for _, r := range recs {
		if r.Event.Kind != ledger.KindRefusal || r.Event.Constraint != nil {
			t.Errorf("seq %d: %+v, want a refusal with no constraint", r.Seq, r.Event)
		}
	}
}

func TestSignedAnswer(t *testing.T) {
	f := newFixture(t, "365d", policy.ScopeGlobal)
	b := f.openWith(t, map[string]string{"dob": "1994-03-02"})
	defer b.Close()

	r, err := b.Ask(Request{Counterparty: "airline", Question: "age>=18", Nonce: "abc-123"})
	if err != nil || !r.Answered || !r.Answer {
		t.Fatalf("Ask = %+v, %v", r, err)
	}
	pub, err := sign.ParsePublicKey(b.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	env := *r.Envelope
	if err := sign.Verify(env, pub, testNow); err != nil {
		t.Fatalf("envelope does not verify: %v", err)
	}
	if env.Nonce != "abc-123" || env.Question != "age >= 18" || env.Counterparty != "airline" || env.LedgerSeq != r.Seq {
		t.Fatalf("envelope fields: %+v", env.Claim)
	}
	if !strings.Contains(r.Learned, "dob <= 2008-12-11") {
		t.Fatalf("learned = %q", r.Learned)
	}

	long := strings.Repeat("n", MaxNonceLen+1)
	if r := ask2(t, b, Request{Counterparty: "airline", Question: "age >= 18", Nonce: long}); r.Answered {
		t.Fatal("oversized nonce must be refused")
	}
}

func ask2(t *testing.T, b *Broker, req Request) Result {
	t.Helper()
	r, err := b.Ask(req)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestConcurrentAsks(t *testing.T) {
	f := newFixture(t, "1", policy.ScopePerCounterparty)
	b := f.openWith(t, map[string]string{"dob": "1994-03-02"})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := b.Ask(Request{Counterparty: "airline", Question: fmt.Sprintf("age >= %d", i)}); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	b.Close()

	recs, _ := ledger.Read(f.pol.LedgerPath)
	v, _ := vault.Open(f.pol.VaultPath, pass)
	if n, err := ledger.Verify(recs, v.PublicKey()); err != nil || n != 32 {
		t.Fatalf("after concurrent asks: %d records, %v", n, err)
	}
	if v.C.LedgerHead.Seq != 32 {
		t.Fatalf("vault head = %d, want 32", v.C.LedgerHead.Seq)
	}
}

func TestSecondOpenIsLocked(t *testing.T) {
	f := newFixture(t, "1", policy.ScopeGlobal)
	b := f.open(t)
	defer b.Close()
	if _, err := Open(f.pol, pass, Options{Now: fixedNow}); err == nil || !strings.Contains(err.Error(), "another attache process") {
		t.Fatalf("second Open = %v, want a lock error", err)
	}
}

func TestWrongPassphrase(t *testing.T) {
	f := newFixture(t, "1", policy.ScopeGlobal)
	if _, err := Open(f.pol, []byte("wrong passphrase!!"), Options{Now: fixedNow}); !errors.Is(err, vault.ErrDecrypt) {
		t.Fatalf("Open = %v, want ErrDecrypt", err)
	}
	// A failed open must release the lock.
	b := f.open(t)
	b.Close()
}

func TestSetValueValidation(t *testing.T) {
	f := newFixture(t, "1", policy.ScopeGlobal)
	b := f.open(t)
	defer b.Close()
	for _, c := range []struct{ attr, val string }{
		{"age", "30"},
		{"height", "180"},
		{"dob", "2999-01-01"},
		{"dob", "1994-02-30"},
		{"x", "48"},
		{"country", "XX"},
	} {
		if err := b.SetValue(c.attr, c.val); err == nil {
			t.Errorf("SetValue(%s, %s) should fail", c.attr, c.val)
		}
	}
	if err := b.SetValue("x", "4_7"); err != nil {
		t.Fatal(err)
	}
	if b.Values()["x"] != "47" {
		t.Fatalf("value not canonicalized: %q", b.Values()["x"])
	}
}

func TestValueChangedAfterDisclosure(t *testing.T) {
	f := newFixture(t, "6", policy.ScopeGlobal)
	b := f.openWith(t, map[string]string{"x": "10"})
	defer b.Close()
	ask(t, b, "mallory", "x < 24") // true: knowledge [0, 23]
	if err := b.SetValue("x", "40"); err != nil {
		t.Fatal(err)
	}
	if r := ask(t, b, "mallory", "x < 12"); r.Answered || !strings.Contains(r.Reason, "contradicts") {
		t.Fatalf("answer after contradictory edit: %+v", r)
	}
	lines, _ := b.Budget("")
	for _, l := range lines {
		if l.Attr == "x" && l.Warning == "" {
			t.Fatal("budget should warn about the contradiction")
		}
	}
}
