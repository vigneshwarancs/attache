package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/vigneshwarancs/attache/internal/predicate"
)

var now = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func TestTemplateLoads(t *testing.T) {
	p, err := Parse([]byte(Template), now)
	if err != nil {
		t.Fatalf("the shipped template must load: %v", err)
	}
	if p.Scope != ScopeGlobal {
		t.Errorf("template scope = %s, want global", p.Scope)
	}
	if err := p.Check("airline-xyz", "age", predicate.Ge); err != nil {
		t.Errorf("airline-xyz should be allowed age >=: %v", err)
	}
	if p.AnswerTTL != 10*time.Minute {
		t.Errorf("ttl = %v", p.AnswerTTL)
	}
	if !strings.HasSuffix(p.VaultPath, "/.attache/vault.enc") || strings.HasPrefix(p.VaultPath, "~") {
		t.Errorf("vault path not expanded: %s", p.VaultPath)
	}
}

const minimal = `
version: 1
principal: me
attributes:
  dob: { type: date, min: 1900-01-01, max: today, floor: 1y }
derived:
  age: { from: dob, kind: age_years }
budget: { scope: global }
counterparties:
  a:
    allow:
      - { attr: age, ops: [">="] }
vault: /tmp/v
ledger: /tmp/l
`

func TestCheck(t *testing.T) {
	p, err := Parse([]byte(minimal), now)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Schema.Attrs["dob"].Floor; got != 365 {
		t.Errorf("1y floor = %d, want 365", got)
	}
	tests := []struct {
		cp, attr string
		op       predicate.Op
		ok       bool
	}{
		{"a", "age", predicate.Ge, true},
		{"a", "age", predicate.Lt, false},
		{"a", "dob", predicate.Ge, false},
		{"stranger", "age", predicate.Ge, false},
	}
	for _, tt := range tests {
		err := p.Check(tt.cp, tt.attr, tt.op)
		if (err == nil) != tt.ok {
			t.Errorf("Check(%s, %s, %s) = %v, want ok=%t", tt.cp, tt.attr, tt.op, err, tt.ok)
		}
	}
	if p.ScopeKey("a") != p.ScopeKey("b") {
		t.Error("global scope must pool counterparties")
	}
}

func TestInvalidPolicies(t *testing.T) {
	tests := []struct {
		name, from, to, wantErr string
	}{
		{"unknown top-level key", "version: 1", "version: 1\nextra: true", "field extra not found"},
		{"wrong version", "version: 1", "version: 2", "version"},
		{"bad principal", "principal: me", "principal: 'm e'", "principal"},
		{"bad type", "type: date", "type: datetime", "type"},
		{"floor too big", "floor: 1y", "floor: 99999y", "exceeds the domain"},
		{"floor zero", "floor: 1y", "floor: 0", "positive"},
		{"floor missing", ", floor: 1y", "", "floor"},
		{"min after max", "min: 1900-01-01, max: today", "min: 2999-01-01, max: today", "greater than max"},
		{"bad date", "min: 1900-01-01", "min: 1900-13-01", "min"},
		{"derived kind", "kind: age_years", "kind: age_months", "kind"},
		{"derived from unknown", "from: dob", "from: birth", "unknown attribute"},
		{"derived clashes", "  age: { from", "  dob: { from", "already used"},
		{"bad scope", "scope: global", "scope: everyone", "budget.scope"},
		{"missing scope", "budget: { scope: global }", "", "budget.scope"},
		{"unknown op", `ops: [">="]`, `ops: ["~="]`, "unknown operator"},
		{"no ops", `ops: [">="]`, `ops: []`, "at least one"},
		{"allow unknown attr", "attr: age", "attr: height", "unknown attribute"},
		{"missing vault", "vault: /tmp/v", "", "vault"},
		{"bad ttl", "ledger: /tmp/l", "ledger: /tmp/l\nanswers: { ttl: soon }", "ttl"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(minimal, tt.from) {
				t.Fatalf("fixture does not contain %q", tt.from)
			}
			src := strings.Replace(minimal, tt.from, tt.to, 1)
			_, err := Parse([]byte(src), now)
			if err == nil {
				t.Fatalf("expected an error containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tt.wantErr)
			}
		})
	}
}

func TestOperatorTypeChecks(t *testing.T) {
	src := `
version: 1
principal: me
attributes:
  c: { type: enum, values: [A, B, C], floor: 1 }
budget: { scope: per_counterparty }
counterparties:
  x:
    allow:
      - { attr: c, ops: ["<"] }
vault: /tmp/v
ledger: /tmp/l
`
	if _, err := Parse([]byte(src), now); err == nil || !strings.Contains(err.Error(), "does not apply") {
		t.Fatalf("ordering op on an enum must be rejected, got %v", err)
	}
	src = strings.Replace(src, `ops: ["<"]`, `ops: [in, "=="]`, 1)
	p, err := Parse([]byte(src), now)
	if err != nil {
		t.Fatal(err)
	}
	if p.ScopeKey("x") == p.ScopeKey("y") {
		t.Error("per_counterparty scope must separate counterparties")
	}

	dup := strings.Replace(src, "values: [A, B, C]", "values: [A, B, A]", 1)
	if _, err := Parse([]byte(dup), now); err == nil {
		t.Error("duplicate enum values must be rejected")
	}
}
