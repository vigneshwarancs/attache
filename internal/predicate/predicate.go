// Package predicate parses the question language and compiles questions
// into regions of a base attribute's domain.
//
// The language is deliberately tiny — one attribute, one operator — because
// it is the API surface the auditor has to reason about exactly:
//
//	age >= 18
//	dob < 1995-01-01
//	salary between 1200000 and 1800000
//	country in [DE, FR, IT]
//	licensed == true
//
// Natural language belongs to the agents on either side. Nothing in the
// enforcement path interprets it.
package predicate

import (
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"

	"github.com/vigneshwarancs/attache/internal/interval"
	"github.com/vigneshwarancs/attache/internal/schema"
)

// Op is a comparison operator.
type Op string

const (
	Lt      Op = "<"
	Le      Op = "<="
	Gt      Op = ">"
	Ge      Op = ">="
	Eq      Op = "=="
	Ne      Op = "!="
	In      Op = "in"
	Between Op = "between"
)

// Ops lists every operator, for validation and help text.
var Ops = []Op{Lt, Le, Gt, Ge, Eq, Ne, In, Between}

// ValidOp reports whether s names an operator.
func ValidOp(s string) bool {
	for _, o := range Ops {
		if string(o) == s {
			return true
		}
	}
	return false
}

// Ordered reports whether the operator needs an ordered type.
func (o Op) Ordered() bool {
	switch o {
	case Lt, Le, Gt, Ge, Between:
		return true
	}
	return false
}

// AppliesTo reports whether the operator is meaningful for a type.
func (o Op) AppliesTo(t schema.Type) bool {
	switch t {
	case schema.Enum:
		return o == Eq || o == Ne || o == In
	case schema.Bool:
		return o == Eq || o == Ne
	}
	return true
}

// Question is a parsed, uncompiled question.
type Question struct {
	Attr string
	Op   Op
	Args []string
}

// String is the canonical form. Two questions that mean the same thing
// syntactically print identically, so the canonical form is what gets
// signed and logged.
func (q Question) String() string {
	switch q.Op {
	case In:
		return fmt.Sprintf("%s in [%s]", q.Attr, strings.Join(q.Args, ", "))
	case Between:
		return fmt.Sprintf("%s between %s and %s", q.Attr, q.Args[0], q.Args[1])
	}
	return fmt.Sprintf("%s %s %s", q.Attr, q.Op, q.Args[0])
}

// MaxInItems bounds the length of an "in" list.
const MaxInItems = 256

// MaxQuestionLen bounds the raw question text.
const MaxQuestionLen = 4096

// Parse parses one question.
func Parse(src string) (Question, error) {
	if len(src) > MaxQuestionLen {
		return Question{}, fmt.Errorf("question longer than %d bytes", MaxQuestionLen)
	}
	toks, err := lex(src)
	if err != nil {
		return Question{}, err
	}
	p := &parser{toks: toks}

	attr := p.next()
	if attr.kind != tIdent {
		return Question{}, fmt.Errorf("expected an attribute name, got %s", attr)
	}
	q := Question{Attr: attr.text}

	op := p.next()
	switch {
	case op.kind == tOp:
		q.Op = Op(op.text)
		lit, err := p.literal()
		if err != nil {
			return Question{}, err
		}
		q.Args = []string{lit}
	case op.kind == tIdent && op.text == "in":
		q.Op = In
		if t := p.next(); t.kind != tLBrack {
			return Question{}, fmt.Errorf("expected [ after in, got %s", t)
		}
		for {
			lit, err := p.literal()
			if err != nil {
				return Question{}, err
			}
			q.Args = append(q.Args, lit)
			if len(q.Args) > MaxInItems {
				return Question{}, fmt.Errorf("in list longer than %d items", MaxInItems)
			}
			t := p.next()
			if t.kind == tRBrack {
				break
			}
			if t.kind != tComma {
				return Question{}, fmt.Errorf("expected , or ] in list, got %s", t)
			}
		}
	case op.kind == tIdent && op.text == "between":
		q.Op = Between
		lo, err := p.literal()
		if err != nil {
			return Question{}, err
		}
		if t := p.next(); t.kind != tIdent || t.text != "and" {
			return Question{}, fmt.Errorf("expected and in between, got %s", t)
		}
		hi, err := p.literal()
		if err != nil {
			return Question{}, err
		}
		q.Args = []string{lo, hi}
	default:
		return Question{}, fmt.Errorf("expected an operator after %q, got %s", q.Attr, op)
	}

	if t := p.next(); t.kind != tEOF {
		return Question{}, fmt.Errorf("unexpected %s after the question", t)
	}
	return q, nil
}

// Compiled is a question resolved against a schema at a point in time.
type Compiled struct {
	Question Question
	// Base is the attribute the region is over. For derived attributes it
	// differs from Question.Attr.
	Base *schema.Attribute
	// Region is the set of base values for which the answer is true,
	// already intersected with the base domain at compile time.
	Region interval.Set
	// Domain is the base attribute's domain at compile time.
	Domain interval.Set
}

// Compile resolves q into a region of its base attribute's domain.
func Compile(q Question, s *schema.Schema, now time.Time) (Compiled, error) {
	base, der, err := s.Lookup(q.Attr)
	if err != nil {
		return Compiled{}, err
	}
	dom := base.Domain(s, now)

	var region interval.Set
	if der != nil {
		region, err = compileAge(q, s, dom, now)
	} else {
		region, err = compileBase(q, base)
	}
	if err != nil {
		return Compiled{}, err
	}
	return Compiled{Question: q, Base: base, Region: region.Intersect(dom), Domain: dom}, nil
}

func compileBase(q Question, a *schema.Attribute) (interval.Set, error) {
	if !q.Op.AppliesTo(a.Type) {
		return interval.Set{}, fmt.Errorf("operator %s does not apply to %s attribute %q", q.Op, a.Type, a.Name)
	}
	vals := make([]int64, len(q.Args))
	for i, lit := range q.Args {
		v, err := a.Parse(lit)
		if err != nil {
			return interval.Set{}, err
		}
		vals[i] = v
	}
	return regionFor(q.Op, vals, func(v int64) interval.Set { return interval.Point(v) })
}

// regionFor builds the region for an operator. at(v) is the set where the
// attribute "equals" v, which for base attributes is {v} and for ages is the
// range of birth dates that make someone exactly v years old.
func regionFor(op Op, vals []int64, at func(int64) interval.Set) (interval.Set, error) {
	all := interval.All()
	switch op {
	case Lt:
		return below(at(vals[0])), nil
	case Le:
		return below(at(vals[0])).Union(at(vals[0])), nil
	case Gt:
		return above(at(vals[0])), nil
	case Ge:
		return above(at(vals[0])).Union(at(vals[0])), nil
	case Eq:
		return at(vals[0]), nil
	case Ne:
		return all.Subtract(at(vals[0])), nil
	case In:
		var s interval.Set
		for _, v := range vals {
			s = s.Union(at(v))
		}
		return s, nil
	case Between:
		lo, hi := vals[0], vals[1]
		if lo > hi {
			return interval.Set{}, fmt.Errorf("between: lower bound is greater than the upper bound")
		}
		return above(at(lo)).Union(at(lo)).Intersect(below(at(hi)).Union(at(hi))), nil
	}
	return interval.Set{}, fmt.Errorf("unknown operator %q", op)
}

// below is every value strictly less than the whole of s; above is every
// value strictly greater. s must be a single contiguous range.
func below(s interval.Set) interval.Set {
	if s.Empty() || s.Min() == math.MinInt64 {
		return interval.Set{}
	}
	return interval.Range(math.MinInt64, s.Min()-1)
}

func above(s interval.Set) interval.Set {
	if s.Empty() || s.Max() == math.MaxInt64 {
		return interval.Set{}
	}
	return interval.Range(s.Max()+1, math.MaxInt64)
}

// MaxAge bounds age literals.
const MaxAge = 200

// compileAge maps an age question onto date-of-birth values. Age is
// decreasing in date of birth, so "age > n" means an *earlier* birth date;
// the operators are mapped onto birth-date regions accordingly.
func compileAge(q Question, s *schema.Schema, dom interval.Set, now time.Time) (interval.Set, error) {
	if q.Op == In && len(q.Args) == 0 {
		return interval.Set{}, fmt.Errorf("in: empty list")
	}
	ages := make([]int64, len(q.Args))
	for i, lit := range q.Args {
		n, err := schema.ParseInt(lit)
		if err != nil {
			return interval.Set{}, fmt.Errorf("%s: %w", q.Attr, err)
		}
		if n < 0 || n > MaxAge {
			return interval.Set{}, fmt.Errorf("%s: age %d is outside 0..%d", q.Attr, n, MaxAge)
		}
		ages[i] = n
	}
	today := s.Today(now)
	atLeast := func(n int64) interval.Set { return ageAtLeast(int(n), today, dom) }
	exactly := func(n int64) interval.Set { return atLeast(n).Subtract(atLeast(n + 1)) }

	switch q.Op {
	case Ge:
		return atLeast(ages[0]), nil
	case Gt:
		return atLeast(ages[0] + 1), nil
	case Le:
		return dom.Subtract(atLeast(ages[0] + 1)), nil
	case Lt:
		return dom.Subtract(atLeast(ages[0])), nil
	case Eq:
		return exactly(ages[0]), nil
	case Ne:
		return dom.Subtract(exactly(ages[0])), nil
	case In:
		var r interval.Set
		for _, n := range ages {
			r = r.Union(exactly(n))
		}
		return r, nil
	case Between:
		if ages[0] > ages[1] {
			return interval.Set{}, fmt.Errorf("between: lower bound is greater than the upper bound")
		}
		return atLeast(ages[0]).Subtract(atLeast(ages[1] + 1)), nil
	}
	return interval.Set{}, fmt.Errorf("unknown operator %q", q.Op)
}

// ageAtLeast is the set of birth dates within dom for which the person is at
// least n years old on day today. Because Birthday is non-decreasing in the
// birth date, the set is a prefix of dom; binary search finds its end.
func ageAtLeast(n int, today int64, dom interval.Set) interval.Set {
	if dom.Empty() {
		return interval.Set{}
	}
	lo, hi := dom.Min(), dom.Max()
	if schema.Birthday(lo, n) > today {
		return interval.Set{}
	}
	// Invariant: Birthday(lo) <= today. Find the largest such birth date.
	for lo < hi {
		mid := lo + (hi-lo+1)/2
		if schema.Birthday(mid, n) <= today {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return interval.Range(dom.Min(), lo).Intersect(dom)
}

// ---- lexer ------------------------------------------------------------------

type tokKind int

const (
	tEOF tokKind = iota
	tIdent
	tLit
	tOp
	tLBrack
	tRBrack
	tComma
)

type token struct {
	kind tokKind
	text string
}

func (t token) String() string {
	if t.kind == tEOF {
		return "end of input"
	}
	return fmt.Sprintf("%q", t.text)
}

type parser struct {
	toks []token
	pos  int
}

func (p *parser) next() token {
	if p.pos >= len(p.toks) {
		return token{kind: tEOF}
	}
	t := p.toks[p.pos]
	p.pos++
	return t
}

func (p *parser) literal() (string, error) {
	t := p.next()
	if t.kind != tIdent && t.kind != tLit {
		return "", fmt.Errorf("expected a value, got %s", t)
	}
	return t.text, nil
}

func lex(src string) ([]token, error) {
	var toks []token
	rs := []rune(src)
	for i := 0; i < len(rs); {
		r := rs[i]
		switch {
		case unicode.IsSpace(r):
			i++
		case r == '[':
			toks = append(toks, token{tLBrack, "["})
			i++
		case r == ']':
			toks = append(toks, token{tRBrack, "]"})
			i++
		case r == ',':
			toks = append(toks, token{tComma, ","})
			i++
		case r == '<' || r == '>' || r == '=' || r == '!':
			op := string(r)
			if i+1 < len(rs) && rs[i+1] == '=' {
				op += "="
			}
			if op == "=" || op == "!" {
				return nil, fmt.Errorf("unknown operator %q (use == or !=)", op)
			}
			toks = append(toks, token{tOp, op})
			i += len(op)
		case r == '"':
			j := i + 1
			for j < len(rs) && rs[j] != '"' {
				j++
			}
			if j >= len(rs) {
				return nil, fmt.Errorf("unterminated string")
			}
			toks = append(toks, token{tLit, string(rs[i+1 : j])})
			i = j + 1
		case unicode.IsLetter(r) || r == '_':
			j := i
			for j < len(rs) && (unicode.IsLetter(rs[j]) || unicode.IsDigit(rs[j]) || rs[j] == '_') {
				j++
			}
			toks = append(toks, token{tIdent, string(rs[i:j])})
			i = j
		case unicode.IsDigit(r) || (r == '-' && i+1 < len(rs) && unicode.IsDigit(rs[i+1])):
			j := i + 1
			for j < len(rs) && (unicode.IsDigit(rs[j]) || rs[j] == '-' || rs[j] == '_') {
				j++
			}
			toks = append(toks, token{tLit, string(rs[i:j])})
			i = j
		default:
			return nil, fmt.Errorf("unexpected character %q", r)
		}
	}
	return toks, nil
}
