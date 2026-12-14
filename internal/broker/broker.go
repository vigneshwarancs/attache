// Package broker is the single path every question takes:
//
//	authorize → parse → compile → audit → answer → ledger → sign
//
// Transports (CLI, HTTP, MCP) stay thin and call Ask. Nothing outside this
// package reads the vault's values.
package broker

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/vigneshwarancs/attache/internal/knowledge"
	"github.com/vigneshwarancs/attache/internal/ledger"
	"github.com/vigneshwarancs/attache/internal/lockfile"
	"github.com/vigneshwarancs/attache/internal/policy"
	"github.com/vigneshwarancs/attache/internal/predicate"
	"github.com/vigneshwarancs/attache/internal/schema"
	"github.com/vigneshwarancs/attache/internal/sign"
	"github.com/vigneshwarancs/attache/internal/vault"
)

// ErrLedgerMismatch means the ledger and the vault disagree about where the
// chain ends — most likely the ledger was truncated or replaced. The broker
// refuses to start rather than answer with forgotten budgets.
var ErrLedgerMismatch = errors.New("ledger does not match the head recorded in the vault")

// Options configures Open.
type Options struct {
	// Now is the clock; nil means time.Now. Tests pin it.
	Now func() time.Time
}

// Broker answers questions on behalf of one principal. It is safe for
// concurrent use; Ask is serialized so audit and ledger append are atomic.
type Broker struct {
	mu    sync.Mutex
	pol   *policy.Policy
	vault *vault.Vault
	led   *ledger.Ledger
	state *knowledge.State
	lock  lockfile.Lock
	now   func() time.Time
}

// Open takes the process lock, decrypts the vault, verifies the ledger
// against the vault's key and recorded head, and replays it into the
// knowledge state. Any inconsistency fails closed.
func Open(pol *policy.Policy, pass []byte, opts Options) (*Broker, error) {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	lk, err := lockfile.Acquire(pol.VaultPath + ".lock")
	if err != nil {
		return nil, err
	}
	b, err := open(pol, pass, now)
	if err != nil {
		lk.Release()
		return nil, err
	}
	b.lock = lk
	return b, nil
}

func open(pol *policy.Policy, pass []byte, now func() time.Time) (*Broker, error) {
	v, err := vault.Open(pol.VaultPath, pass)
	if err != nil {
		return nil, err
	}
	recs, err := ledger.Read(pol.LedgerPath)
	if err != nil {
		return nil, fmt.Errorf("read ledger: %w", err)
	}
	if _, err := ledger.Verify(recs, v.PublicKey()); err != nil {
		return nil, fmt.Errorf("ledger failed verification, refusing to start: %w", err)
	}

	head := v.C.LedgerHead
	if head.Seq > int64(len(recs)) {
		return nil, fmt.Errorf("%w: vault expects %d records, ledger has %d (truncated?)", ErrLedgerMismatch, head.Seq, len(recs))
	}
	if head.Seq > 0 && recs[head.Seq-1].Hash != head.Hash {
		return nil, fmt.Errorf("%w: record %d has a different hash (replaced?)", ErrLedgerMismatch, head.Seq)
	}

	st := knowledge.NewState()
	for _, r := range recs {
		ev := r.Event
		if ev.Kind == ledger.KindAnswer && ev.Constraint != nil {
			st.Record(pol.ScopeKey(ev.Counterparty), ev.Attr, *ev.Constraint)
		}
	}

	lastSeq, lastHash := int64(0), ledger.GenesisHash
	if n := len(recs); n > 0 {
		lastSeq, lastHash = recs[n-1].Seq, recs[n-1].Hash
	}
	// Records past the head are validly signed by this key: a previous run
	// appended them and stopped before saving the vault. Adopt them.
	if lastSeq != head.Seq {
		v.C.LedgerHead = vault.Head{Seq: lastSeq, Hash: lastHash}
		if err := v.Save(); err != nil {
			return nil, err
		}
	}

	led, err := ledger.Open(pol.LedgerPath, v.PrivateKey(), lastSeq, lastHash, now)
	if err != nil {
		return nil, err
	}
	return &Broker{pol: pol, vault: v, led: led, state: st, now: now}, nil
}

// Close releases the ledger and the process lock.
func (b *Broker) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	err := b.led.Close()
	if b.lock != nil {
		if lerr := b.lock.Release(); err == nil {
			err = lerr
		}
	}
	return err
}

// Policy returns the loaded policy.
func (b *Broker) Policy() *policy.Policy { return b.pol }

// PublicKey is the key that signs answers and ledger records.
func (b *Broker) PublicKey() string { return sign.FormatPublicKey(b.vault.PublicKey()) }

// Request is one question from one counterparty.
type Request struct {
	Counterparty string
	Question     string
	// Nonce is chosen by the counterparty and echoed in the signed answer,
	// so the counterparty can reject replays of old answers.
	Nonce string
}

// Result is the outcome of Ask. A refusal is a normal result, not an error.
type Result struct {
	Answered bool
	Answer   bool
	// Question is the canonical form when it parsed, else the raw text.
	Question string
	// Attr is the base attribute the question was compiled onto.
	Attr string
	// Learned describes what the counterparty now knows, e.g. "dob <= 2008-12-11".
	Learned string
	Reason  string
	Bits    float64
	// Remaining is how many values the counterparty still considers possible.
	Remaining uint64
	Floor     uint64
	Unit      func(uint64) string `json:"-"`
	Seq       int64
	Envelope  *sign.Envelope
}

// MaxNonceLen bounds the counterparty-supplied nonce.
const MaxNonceLen = 128

// Ask audits and, if permitted, answers a question. A non-nil error means a
// system failure (for example, the ledger could not be written); in that case
// no answer is returned.
func (b *Broker) Ask(req Request) (Result, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()

	if len(req.Nonce) > MaxNonceLen || !utf8.ValidString(req.Nonce) {
		return b.refuse(req, Result{Question: clip(req.Question)}, "nonce must be valid UTF-8 of at most 128 bytes")
	}

	q, err := predicate.Parse(req.Question)
	if err != nil {
		return b.refuse(req, Result{Question: clip(req.Question)}, "could not parse question: "+err.Error())
	}
	res := Result{Question: q.String()}

	if err := b.pol.Check(req.Counterparty, q.Attr, q.Op); err != nil {
		return b.refuse(req, res, err.Error())
	}

	c, err := predicate.Compile(q, b.pol.Schema, now)
	if err != nil {
		return b.refuse(req, res, err.Error())
	}
	base := c.Base
	res.Attr, res.Floor, res.Unit = base.Name, base.Floor, base.FormatSize

	raw, ok := b.vault.C.Values[base.Name]
	if !ok {
		return b.refuse(req, res, fmt.Sprintf("no value is set for %s", base.Name))
	}
	secret, err := base.Parse(raw)
	if err != nil {
		return Result{}, fmt.Errorf("stored value for %s is invalid: %w", base.Name, err)
	}

	scope := b.pol.ScopeKey(req.Counterparty)
	known := b.state.Known(scope, base.Name, c.Domain)

	// The audit decision. Note what is *not* passed: the secret.
	verdict := knowledge.Decide(known, c.Region, base.Floor)
	if !verdict.Allowed {
		res.Remaining = known.Size()
		return b.refuse(req, res, fmt.Sprintf("a %s would leave %s possible, below the floor of %s",
			verdict.Branch, base.FormatSize(verdict.Left), base.FormatSize(base.Floor)))
	}

	if !known.Contains(secret) {
		// Only reachable if the vault value was changed after disclosures
		// that contradict it. Answering would assert something inconsistent.
		res.Remaining = known.Size()
		return b.refuse(req, res, fmt.Sprintf("the stored %s contradicts earlier answers; review with `attache budget`", base.Name))
	}

	answer := c.Region.Contains(secret)
	after, constraint := verdict.IfTrue, c.Region
	if !answer {
		after, constraint = verdict.IfFalse, c.Domain.Subtract(c.Region)
	}
	bits := knowledge.Bits(known.Size(), after.Size())

	rec, err := b.led.Append(ledger.Event{
		Kind:         ledger.KindAnswer,
		Counterparty: req.Counterparty,
		Question:     res.Question,
		Attr:         base.Name,
		Answer:       &answer,
		Constraint:   &constraint,
		BitsMilli:    int64(math.Round(bits * 1000)),
		Nonce:        req.Nonce,
	})
	if err != nil {
		return Result{}, err
	}
	b.state.Record(scope, base.Name, constraint)
	// If saving the head fails the answer is withheld but stays counted as
	// disclosed: over-counting what someone knows is the safe direction.
	if err := b.saveHead(rec); err != nil {
		return Result{}, err
	}

	env, err := sign.Sign(b.vault.PrivateKey(), sign.Claim{
		Principal:    b.pol.Principal,
		Counterparty: req.Counterparty,
		Question:     res.Question,
		Answer:       answer,
		Nonce:        req.Nonce,
		IssuedAt:     now.UTC().Format(time.RFC3339),
		ExpiresAt:    now.Add(b.pol.AnswerTTL).UTC().Format(time.RFC3339),
		LedgerSeq:    rec.Seq,
	})
	if err != nil {
		return Result{}, err
	}

	res.Answered, res.Answer = true, answer
	res.Learned = base.FormatRegion(constraint.Intersect(c.Domain), c.Domain)
	res.Bits = bits
	res.Remaining = after.Size()
	res.Seq = rec.Seq
	res.Envelope = &env
	return res, nil
}

func (b *Broker) refuse(req Request, res Result, reason string) (Result, error) {
	rec, err := b.led.Append(ledger.Event{
		Kind:         ledger.KindRefusal,
		Counterparty: clip(req.Counterparty),
		Question:     res.Question,
		Attr:         res.Attr,
		Reason:       reason,
		Nonce:        clip(req.Nonce),
	})
	if err != nil {
		return Result{}, err
	}
	if err := b.saveHead(rec); err != nil {
		return Result{}, err
	}
	res.Reason, res.Seq = reason, rec.Seq
	return res, nil
}

func (b *Broker) saveHead(rec ledger.Record) error {
	b.vault.C.LedgerHead = vault.Head{Seq: rec.Seq, Hash: rec.Hash}
	if err := b.vault.Save(); err != nil {
		return fmt.Errorf("record ledger head: %w", err)
	}
	return nil
}

// clip bounds untrusted strings written to the ledger.
func clip(s string) string {
	const n = 256
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// BudgetLine summarizes one attribute for one knowledge scope.
type BudgetLine struct {
	Attr       string
	Floor      uint64
	DomainSize uint64
	Remaining  uint64
	// Headroom is how many more values could be ruled out before the floor.
	Headroom  uint64
	Bits      float64
	Disclosed bool
	Known     string
	Unit      func(uint64) string `json:"-"`
	// Warning is set when the stored value contradicts what was disclosed.
	Warning string
}

// Budget reports, for each attribute, what the scope that counterparty draws
// from currently knows. In global scope the counterparty is ignored.
func (b *Broker) Budget(counterparty string) ([]BudgetLine, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pol.Scope == policy.ScopePerCounterparty {
		if _, ok := b.pol.Counterparties[counterparty]; !ok {
			return nil, fmt.Errorf("budget scope is per_counterparty: name a counterparty with --as")
		}
	}
	scope := b.pol.ScopeKey(counterparty)
	now := b.now()

	names := make([]string, 0, len(b.pol.Schema.Attrs))
	for n := range b.pol.Schema.Attrs {
		names = append(names, n)
	}
	sort.Strings(names)

	var out []BudgetLine
	for _, n := range names {
		a := b.pol.Schema.Attrs[n]
		dom := a.Domain(b.pol.Schema, now)
		known := b.state.Known(scope, n, dom)
		line := BudgetLine{
			Attr:       n,
			Floor:      a.Floor,
			DomainSize: dom.Size(),
			Remaining:  known.Size(),
			Bits:       knowledge.Bits(dom.Size(), known.Size()),
			Disclosed:  b.state.Disclosed(scope, n),
			Known:      a.FormatRegion(known, dom),
			Unit:       a.FormatSize,
		}
		if line.Remaining > line.Floor {
			line.Headroom = line.Remaining - line.Floor
		}
		if raw, ok := b.vault.C.Values[n]; ok {
			if v, err := a.Parse(raw); err == nil && !known.Contains(v) {
				line.Warning = "stored value contradicts what was disclosed"
			}
		}
		out = append(out, line)
	}
	return out, nil
}

// SetValue validates and stores an attribute value.
func (b *Broker) SetValue(attr, raw string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, ok := b.pol.Schema.Attrs[attr]
	if !ok {
		if _, derived := b.pol.Schema.Derived[attr]; derived {
			return fmt.Errorf("%s is derived; set its base attribute instead", attr)
		}
		return fmt.Errorf("unknown attribute %q", attr)
	}
	v, err := a.Parse(raw)
	if err != nil {
		return err
	}
	if !a.Domain(b.pol.Schema, b.now()).Contains(v) {
		return fmt.Errorf("%s: %s is outside the declared domain", attr, raw)
	}
	b.vault.C.Values[attr] = a.Format(v)
	return b.vault.Save()
}

// Values returns the stored values. Only the CLI's `vault show` uses this.
func (b *Broker) Values() map[string]string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]string, len(b.vault.C.Values))
	for k, v := range b.vault.C.Values {
		out[k] = v
	}
	return out
}

// Schema exposes the attribute definitions for display.
func (b *Broker) Schema() *schema.Schema { return b.pol.Schema }
