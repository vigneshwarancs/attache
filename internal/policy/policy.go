// Package policy loads the YAML file that declares what may be asked, by
// whom, and how much any counterparty may ever learn.
//
// The policy is meant to live in version control. It is strict: an unknown
// key, attribute, operator or counterparty is a load error, never a silently
// ignored setting. The policy owns what it declares — nothing is merged in
// from defaults.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/vigneshwarancs/attache/internal/predicate"
	"github.com/vigneshwarancs/attache/internal/schema"
)

// Budget scopes.
const (
	// ScopeGlobal assumes every counterparty shares what it learns, so all of
	// them draw from one knowledge pool. The safe default.
	ScopeGlobal = "global"
	// ScopePerCounterparty tracks each counterparty separately. Only correct
	// if counterparties genuinely cannot collude.
	ScopePerCounterparty = "per_counterparty"
)

// Policy is a validated attache.yaml.
type Policy struct {
	Version        int
	Principal      string
	Schema         *schema.Schema
	Scope          string
	Counterparties map[string]*Counterparty
	VaultPath      string
	LedgerPath     string
	AnswerTTL      time.Duration
}

// Counterparty is an agent permitted to ask questions.
type Counterparty struct {
	Name string
	// Allow maps attribute name (base or derived) to permitted operators.
	Allow map[string]map[predicate.Op]bool
}

// ScopeKey is the knowledge pool a counterparty draws from.
func (p *Policy) ScopeKey(counterparty string) string {
	if p.Scope == ScopePerCounterparty {
		return counterparty
	}
	return "*"
}

// ErrNotAllowed marks a question the policy does not permit.
var ErrNotAllowed = errors.New("not allowed")

// Check reports whether a counterparty may ask attr with op.
func (p *Policy) Check(counterparty, attr string, op predicate.Op) error {
	cp, ok := p.Counterparties[counterparty]
	if !ok {
		return fmt.Errorf("%w: unknown counterparty %q", ErrNotAllowed, counterparty)
	}
	ops, ok := cp.Allow[attr]
	if !ok {
		return fmt.Errorf("%w: %s may not ask about %s", ErrNotAllowed, counterparty, attr)
	}
	if !ops[op] {
		return fmt.Errorf("%w: operator %s is not allowed for %s on %s", ErrNotAllowed, op, counterparty, attr)
	}
	return nil
}

// ---- file schema ------------------------------------------------------------

type fileYAML struct {
	Version        int                    `yaml:"version"`
	Principal      string                 `yaml:"principal"`
	Timezone       string                 `yaml:"timezone"`
	Attributes     map[string]attrYAML    `yaml:"attributes"`
	Derived        map[string]derivedYAML `yaml:"derived"`
	Budget         budgetYAML             `yaml:"budget"`
	Counterparties map[string]counterYAML `yaml:"counterparties"`
	Vault          string                 `yaml:"vault"`
	Ledger         string                 `yaml:"ledger"`
	Answers        answersYAML            `yaml:"answers"`
}

type attrYAML struct {
	Type   string   `yaml:"type"`
	Min    string   `yaml:"min"`
	Max    string   `yaml:"max"`
	Values []string `yaml:"values"`
	Floor  string   `yaml:"floor"`
}

type derivedYAML struct {
	From string `yaml:"from"`
	Kind string `yaml:"kind"`
}

type budgetYAML struct {
	Scope string `yaml:"scope"`
}

type counterYAML struct {
	Allow []allowYAML `yaml:"allow"`
}

type allowYAML struct {
	Attr string   `yaml:"attr"`
	Ops  []string `yaml:"ops"`
}

type answersYAML struct {
	TTL string `yaml:"ttl"`
}

var nameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)

// Load reads and validates a policy file.
func Load(path string, now time.Time) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	p, err := Parse(b, now)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Parse validates policy bytes. now is needed because a date attribute with
// max: today has a domain that depends on the date.
func Parse(b []byte, now time.Time) (*Policy, error) {
	var f fileYAML
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}

	if f.Version != 1 {
		return nil, fmt.Errorf("version: want 1, got %d", f.Version)
	}
	if !nameRE.MatchString(f.Principal) {
		return nil, fmt.Errorf("principal: %q is not a valid name", f.Principal)
	}

	p := &Policy{
		Version:        f.Version,
		Principal:      f.Principal,
		Counterparties: map[string]*Counterparty{},
	}

	loc := time.UTC
	if f.Timezone != "" {
		l, err := time.LoadLocation(f.Timezone)
		if err != nil {
			return nil, fmt.Errorf("timezone: %w", err)
		}
		loc = l
	}
	sch := &schema.Schema{
		Attrs:   map[string]*schema.Attribute{},
		Derived: map[string]*schema.Derived{},
		Loc:     loc,
	}
	p.Schema = sch

	if len(f.Attributes) == 0 {
		return nil, errors.New("attributes: at least one is required")
	}
	for _, name := range sortedKeys(f.Attributes) {
		a, err := buildAttr(name, f.Attributes[name], sch, now)
		if err != nil {
			return nil, fmt.Errorf("attributes.%s: %w", name, err)
		}
		sch.Attrs[name] = a
	}

	for _, name := range sortedKeys(f.Derived) {
		d := f.Derived[name]
		if !nameRE.MatchString(name) {
			return nil, fmt.Errorf("derived: %q is not a valid name", name)
		}
		if _, clash := sch.Attrs[name]; clash {
			return nil, fmt.Errorf("derived.%s: name already used by an attribute", name)
		}
		if schema.DerivedKind(d.Kind) != schema.AgeYears {
			return nil, fmt.Errorf("derived.%s: kind must be %q", name, schema.AgeYears)
		}
		base, ok := sch.Attrs[d.From]
		if !ok {
			return nil, fmt.Errorf("derived.%s: from: unknown attribute %q", name, d.From)
		}
		if base.Type != schema.Date {
			return nil, fmt.Errorf("derived.%s: age_years needs a date attribute, %q is %s", name, d.From, base.Type)
		}
		sch.Derived[name] = &schema.Derived{Name: name, From: d.From, Kind: schema.AgeYears}
	}

	switch f.Budget.Scope {
	case "":
		return nil, errors.New("budget.scope: required (global or per_counterparty)")
	case ScopeGlobal, ScopePerCounterparty:
		p.Scope = f.Budget.Scope
	default:
		return nil, fmt.Errorf("budget.scope: %q is not global or per_counterparty", f.Budget.Scope)
	}

	for _, name := range sortedKeys(f.Counterparties) {
		if !nameRE.MatchString(name) {
			return nil, fmt.Errorf("counterparties: %q is not a valid name", name)
		}
		cp := &Counterparty{Name: name, Allow: map[string]map[predicate.Op]bool{}}
		for i, al := range f.Counterparties[name].Allow {
			where := fmt.Sprintf("counterparties.%s.allow[%d]", name, i)
			base, der, err := sch.Lookup(al.Attr)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", where, err)
			}
			if len(al.Ops) == 0 {
				return nil, fmt.Errorf("%s: ops: at least one is required", where)
			}
			if _, dup := cp.Allow[al.Attr]; dup {
				return nil, fmt.Errorf("%s: %s is listed twice", where, al.Attr)
			}
			ops := map[predicate.Op]bool{}
			for _, o := range al.Ops {
				if !predicate.ValidOp(o) {
					return nil, fmt.Errorf("%s: unknown operator %q", where, o)
				}
				op := predicate.Op(o)
				if der == nil && !op.AppliesTo(base.Type) {
					return nil, fmt.Errorf("%s: operator %s does not apply to %s attribute %q", where, op, base.Type, al.Attr)
				}
				ops[op] = true
			}
			cp.Allow[al.Attr] = ops
		}
		p.Counterparties[name] = cp
	}

	if f.Vault == "" {
		return nil, errors.New("vault: path is required")
	}
	if f.Ledger == "" {
		return nil, errors.New("ledger: path is required")
	}
	var err error
	if p.VaultPath, err = expandHome(f.Vault); err != nil {
		return nil, err
	}
	if p.LedgerPath, err = expandHome(f.Ledger); err != nil {
		return nil, err
	}

	p.AnswerTTL = 10 * time.Minute
	if f.Answers.TTL != "" {
		d, err := time.ParseDuration(f.Answers.TTL)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("answers.ttl: %q is not a positive duration", f.Answers.TTL)
		}
		p.AnswerTTL = d
	}
	return p, nil
}

func buildAttr(name string, y attrYAML, sch *schema.Schema, now time.Time) (*schema.Attribute, error) {
	if !nameRE.MatchString(name) {
		return nil, fmt.Errorf("%q is not a valid name", name)
	}
	a := &schema.Attribute{Name: name, Type: schema.Type(y.Type)}

	switch a.Type {
	case schema.Date, schema.Int:
		if len(y.Values) > 0 {
			return nil, errors.New("values: only enum attributes have values")
		}
		if y.Min == "" || y.Max == "" {
			return nil, errors.New("min and max are required")
		}
		var err error
		if a.Min, err = a.Parse(y.Min); err != nil {
			return nil, fmt.Errorf("min: %w", err)
		}
		if a.Type == schema.Date && y.Max == "today" {
			a.MaxToday = true
		} else if a.Max, err = a.Parse(y.Max); err != nil {
			return nil, fmt.Errorf("max: %w", err)
		}
	case schema.Enum:
		if y.Min != "" || y.Max != "" {
			return nil, errors.New("min/max do not apply to enum attributes")
		}
		if len(y.Values) == 0 {
			return nil, errors.New("values: an enum needs at least one value")
		}
		seen := map[string]bool{}
		for _, v := range y.Values {
			if v == "" || seen[v] {
				return nil, fmt.Errorf("values: %q is empty or duplicated", v)
			}
			seen[v] = true
		}
		a.Values = append([]string(nil), y.Values...)
	case schema.Bool:
		if y.Min != "" || y.Max != "" || len(y.Values) > 0 {
			return nil, errors.New("min/max/values do not apply to bool attributes")
		}
	default:
		return nil, fmt.Errorf("type: %q is not date, int, enum or bool", y.Type)
	}

	dom := a.Domain(sch, now)
	if dom.Empty() {
		return nil, errors.New("min is greater than max")
	}

	floor, err := parseFloor(a.Type, y.Floor)
	if err != nil {
		return nil, fmt.Errorf("floor: %w", err)
	}
	if size := dom.Size(); floor > size {
		return nil, fmt.Errorf("floor: %d exceeds the domain size %d, so nothing could ever be answered", floor, size)
	}
	a.Floor = floor
	return a, nil
}

// parseFloor accepts a positive integer; date floors may also be written
// with a d (days) or y (365-day years) suffix.
func parseFloor(t schema.Type, s string) (uint64, error) {
	if s == "" {
		return 0, errors.New("required (1 allows full disclosure)")
	}
	mult := uint64(1)
	if t == schema.Date {
		switch {
		case strings.HasSuffix(s, "d"):
			s = strings.TrimSuffix(s, "d")
		case strings.HasSuffix(s, "y"):
			s, mult = strings.TrimSuffix(s, "y"), 365
		}
	}
	n, err := strconv.ParseUint(strings.ReplaceAll(s, "_", ""), 10, 64)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%q is not a positive count", s)
	}
	if n > math.MaxUint64/mult {
		return 0, fmt.Errorf("%q is too large", s)
	}
	return n * mult, nil
}

func expandHome(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve ~: %w", err)
		}
		return filepath.Join(home, p[1:]), nil
	}
	return p, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
