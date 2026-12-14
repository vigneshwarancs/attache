// Package knowledge tracks what each counterparty can still believe about
// each attribute, and decides whether a question may be answered.
//
// # The guarantee
//
// For every attribute with floor f, no counterparty (or, in global scope, no
// coalition of counterparties) can ever narrow the set of values it considers
// possible below f — however many questions it asks and however it chains
// them.
//
// # Why the decision never looks at the secret
//
// A naive auditor refuses when the *true* answer would reveal too much. That
// refusal is itself a signal: if "is dob < X?" is refused only when the
// answer is yes, a refusal means yes. Decide instead refuses when *either*
// possible answer would breach the floor. Its inputs are the counterparty's
// current knowledge, the question and the floor — all of which the
// counterparty knows — so a refusal tells it nothing it could not have
// computed itself. This is simulatable auditing (Kenthapadi, Mishra & Nissim,
// PODS 2005); broker.TestRefusalsAreIndependentOfSecret checks it
// exhaustively, end to end.
package knowledge

import (
	"math"

	"github.com/vigneshwarancs/attache/internal/interval"
)

// Verdict is the outcome of Decide.
type Verdict struct {
	Allowed bool
	// Branch is the answer that would have breached the floor ("yes" or
	// "no") and Left is how many values it would have left. Set on refusal.
	Branch string
	Left   uint64
	// IfTrue and IfFalse are the knowledge sets that each answer would leave.
	IfTrue  interval.Set
	IfFalse interval.Set
}

// Decide reports whether a question selecting region q may be answered,
// given current knowledge k and the attribute's floor. It must not be passed
// — and does not need — the secret value.
func Decide(k, q interval.Set, floor uint64) Verdict {
	yes := k.Intersect(q)
	no := k.Subtract(q)
	v := Verdict{IfTrue: yes, IfFalse: no}

	// An empty branch is an answer the counterparty already knows cannot
	// occur, so it reveals nothing. Only reachable branches are checked.
	breach := func(s interval.Set) bool { return !s.Empty() && s.Size() < floor }
	switch {
	case breach(yes):
		v.Branch, v.Left = "yes", yes.Size()
	case breach(no):
		v.Branch, v.Left = "no", no.Size()
	default:
		v.Allowed = true
	}
	return v
}

// Bits is the information an answer revealed, log2(before/after), under a
// uniform prior over the counterparty's knowledge set. It is reported for
// humans; enforcement is on set size, which does not depend on a prior.
func Bits(before, after uint64) float64 {
	if after == 0 || before <= after {
		return 0
	}
	return math.Log2(float64(before) / float64(after))
}

// State holds, per scope and attribute, the intersection of every
// constraint disclosed so far. Absence means nothing has been disclosed.
//
// Constraints are kept separately from the domain because a domain can grow
// (a date attribute bounded by today). Knowledge is always Constraint ∩
// Domain(now).
type State struct {
	m map[string]map[string]interval.Set
}

// NewState returns empty knowledge.
func NewState() *State { return &State{m: map[string]map[string]interval.Set{}} }

// Known is what scope considers possible for attr, given the current domain.
func (s *State) Known(scope, attr string, domain interval.Set) interval.Set {
	if c, ok := s.m[scope][attr]; ok {
		return c.Intersect(domain)
	}
	return domain
}

// Disclosed reports whether scope has learned anything about attr.
func (s *State) Disclosed(scope, attr string) bool {
	_, ok := s.m[scope][attr]
	return ok
}

// Record intersects a new constraint into scope's knowledge of attr.
func (s *State) Record(scope, attr string, constraint interval.Set) {
	if s.m[scope] == nil {
		s.m[scope] = map[string]interval.Set{}
	}
	if c, ok := s.m[scope][attr]; ok {
		s.m[scope][attr] = c.Intersect(constraint)
		return
	}
	s.m[scope][attr] = constraint
}
