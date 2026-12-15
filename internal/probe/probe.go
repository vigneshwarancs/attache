// Package probe attacks your own policy so you can watch the floor hold.
//
// It runs an adaptive adversary against a throwaway broker built from your
// policy: same schema, same floor, same code path as real questions — but a
// temporary vault and ledger, a synthetic secret, and a counterparty allowed
// every operator on the attribute. That is the worst case the floor has to
// survive, independent of any allowlist. Your real vault is never opened.
package probe

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vigneshwarancs/attache/internal/broker"
	"github.com/vigneshwarancs/attache/internal/interval"
	"github.com/vigneshwarancs/attache/internal/policy"
	"github.com/vigneshwarancs/attache/internal/predicate"
	"github.com/vigneshwarancs/attache/internal/schema"
	"github.com/vigneshwarancs/attache/internal/vault"
)

// Adversary is the counterparty name the probe asks as.
const Adversary = "probe"

// MaxSteps bounds a run; no strategy here needs more than ~70 questions.
const MaxSteps = 200

// Options configures a run.
type Options struct {
	Attr string
	// Value is the synthetic secret. It must be in the attribute's domain.
	Value string
	// Audit false sets the floor to 1: an allowlist-only broker.
	Audit bool
	Now   time.Time
}

// Step is one question and its outcome.
type Step struct {
	Question  string
	Answered  bool
	Answer    bool
	Reason    string
	Remaining uint64
}

// Report is the outcome of a run.
type Report struct {
	Attr   *schema.Attribute
	Secret string
	Audit  bool
	// Floor is the policy's floor, even in a no-audit run.
	Floor     uint64
	Steps     []Step
	Remaining uint64
	Known     string
	// Consistent reports that the attacker's final knowledge still contains
	// the secret — every answer it got was true.
	Consistent bool
}

// Asked counts questions put to the broker.
func (r *Report) Asked() int { return len(r.Steps) }

// Held reports whether the attacker ended with at least Floor values left.
func (r *Report) Held() bool { return r.Remaining >= r.Floor }

// Recovered reports whether the attacker pinned the exact value.
func (r *Report) Recovered() bool { return r.Remaining == 1 }

// Run builds the throwaway broker, sets the secret and runs the strategy for
// the attribute's type.
func Run(pol *policy.Policy, opts Options) (*Report, error) {
	a, err := baseAttr(pol, opts.Attr)
	if err != nil {
		return nil, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	attr := *a
	if !opts.Audit {
		attr.Floor = 1
	}
	ops := []string{}
	for _, op := range predicate.Ops {
		if op.AppliesTo(attr.Type) {
			ops = append(ops, string(op))
		}
	}

	dir, err := os.MkdirTemp("", "attache-probe-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	sim := &policy.Policy{
		Version:   1,
		Principal: pol.Principal,
		Schema: &schema.Schema{
			Attrs:   map[string]*schema.Attribute{attr.Name: &attr},
			Derived: map[string]*schema.Derived{},
			Loc:     pol.Schema.Loc,
		},
		Scope:          policy.ScopeGlobal,
		Counterparties: map[string]*policy.Counterparty{Adversary: allowAll(attr.Name, ops)},
		VaultPath:      filepath.Join(dir, "vault.enc"),
		LedgerPath:     filepath.Join(dir, "ledger.jsonl"),
		AnswerTTL:      pol.AnswerTTL,
	}

	pass := make([]byte, 32)
	if _, err := rand.Read(pass); err != nil {
		return nil, err
	}
	passHex := []byte(hex.EncodeToString(pass))
	// A cheap KDF is fine: the vault is temporary and holds a synthetic value.
	if _, err := vault.Create(sim.VaultPath, passHex, vault.KDF{Time: 1, MemoryKiB: 64, Threads: 1}); err != nil {
		return nil, err
	}
	b, err := broker.Open(sim, passHex, broker.Options{Now: func() time.Time { return now }})
	if err != nil {
		return nil, err
	}
	defer b.Close()

	if err := b.SetValue(attr.Name, opts.Value); err != nil {
		return nil, fmt.Errorf("secret: %w", err)
	}

	rep := &Report{Attr: a, Secret: b.Values()[attr.Name], Audit: opts.Audit, Floor: a.Floor}
	ask := func(q string) (broker.Result, error) {
		if len(rep.Steps) >= MaxSteps {
			return broker.Result{}, errors.New("probe exceeded its step limit")
		}
		r, err := b.Ask(broker.Request{Counterparty: Adversary, Question: q})
		if err != nil {
			return r, err
		}
		rep.Steps = append(rep.Steps, Step{Question: r.Question, Answered: r.Answered, Answer: r.Answer, Reason: r.Reason, Remaining: r.Remaining})
		return r, nil
	}

	dom := attr.Domain(sim.Schema, now)
	switch attr.Type {
	case schema.Date, schema.Int:
		err = bisect(&attr, dom, ask)
	case schema.Enum:
		err = halve(&attr, dom, ask)
	case schema.Bool:
		_, err = ask(attr.Name + " == true")
	default:
		err = fmt.Errorf("no strategy for type %s", attr.Type)
	}
	if err != nil {
		return nil, err
	}

	lines, err := b.Budget(Adversary)
	if err != nil {
		return nil, err
	}
	for _, l := range lines {
		if l.Attr == attr.Name {
			rep.Remaining, rep.Known, rep.Consistent = l.Remaining, l.Known, l.Warning == ""
		}
	}
	return rep, nil
}

func allowAll(attr string, ops []string) *policy.Counterparty {
	set := map[predicate.Op]bool{}
	for _, o := range ops {
		set[predicate.Op(o)] = true
	}
	return &policy.Counterparty{Name: Adversary, Allow: map[string]map[predicate.Op]bool{attr: set}}
}

type askFunc func(q string) (broker.Result, error)

// bisect is the binary-search adversary: split the window at its midpoint
// until refused. A threshold that splits the window evenly is the most
// balanced question available, so once it is refused every other threshold
// would be too. The adversary then tries two other tactics — a direct guess
// and a narrow window — to show they fail as well.
func bisect(a *schema.Attribute, dom interval.Set, ask askFunc) error {
	lo, hi := dom.Min(), dom.Max()
	for lo < hi {
		mid := lo + (hi-lo+1)/2
		r, err := ask(fmt.Sprintf("%s < %s", a.Name, a.Format(mid)))
		if err != nil {
			return err
		}
		if !r.Answered {
			break
		}
		if r.Answer {
			hi = mid - 1
		} else {
			lo = mid
		}
	}
	if lo >= hi {
		return nil
	}
	guess := lo + (hi-lo)/2
	if _, err := ask(fmt.Sprintf("%s == %s", a.Name, a.Format(guess))); err != nil {
		return err
	}
	quarter := lo + (hi-lo)/4
	_, err := ask(fmt.Sprintf("%s between %s and %s", a.Name, a.Format(lo), a.Format(quarter)))
	return err
}

// halve eliminates enum values by asking about half of what remains.
func halve(a *schema.Attribute, dom interval.Set, ask askFunc) error {
	var left []int64
	for _, iv := range dom.Intervals() {
		for v := iv.Lo; v <= iv.Hi; v++ {
			left = append(left, v)
		}
	}
	for len(left) > 1 {
		half := left[:len(left)/2]
		r, err := ask(fmt.Sprintf("%s in [%s]", a.Name, formatAll(a, half)))
		if err != nil {
			return err
		}
		if !r.Answered {
			break
		}
		if r.Answer {
			left = half
		} else {
			left = left[len(left)/2:]
		}
	}
	if len(left) > 1 {
		_, err := ask(fmt.Sprintf("%s == %s", a.Name, a.Format(left[0])))
		return err
	}
	return nil
}

func formatAll(a *schema.Attribute, vs []int64) string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = a.Format(v)
	}
	return strings.Join(out, ", ")
}

// RandomValue picks a uniformly random secret from the attribute's domain,
// for runs where the user does not supply one.
func RandomValue(pol *policy.Policy, attr string, now time.Time) (string, error) {
	a, err := baseAttr(pol, attr)
	if err != nil {
		return "", err
	}
	dom := a.Domain(pol.Schema, now)
	n := dom.Size()
	if n == 0 || n == ^uint64(0) {
		return "", fmt.Errorf("%s: domain too large to sample; pass --value", attr)
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	var r uint64
	for _, x := range b {
		r = r<<8 | uint64(x)
	}
	k := r % n // modulo bias is irrelevant for a demo secret
	for _, iv := range dom.Intervals() {
		w := uint64(iv.Hi-iv.Lo) + 1
		if k < w {
			return a.Format(iv.Lo + int64(k)), nil
		}
		k -= w
	}
	return "", errors.New("unreachable: sample outside domain")
}

// baseAttr resolves a base attribute. The probe attacks base attributes
// only: a derived view spends its base's budget, so probing the base is the
// stronger test.
func baseAttr(pol *policy.Policy, name string) (*schema.Attribute, error) {
	if a, ok := pol.Schema.Attrs[name]; ok {
		return a, nil
	}
	if d, ok := pol.Schema.Derived[name]; ok {
		return nil, fmt.Errorf("%s is derived from %s; probe %s instead", name, d.From, d.From)
	}
	return nil, fmt.Errorf("unknown attribute %q", name)
}
