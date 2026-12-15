package probe

import (
	"strings"
	"testing"
	"time"

	"github.com/vigneshwarancs/attache/internal/policy"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func loadTemplate(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(policy.Template), now)
	if err != nil {
		t.Fatal(err)
	}
	// Point the real paths somewhere that must never be touched.
	p.VaultPath = "/nonexistent/should-not-be-opened/vault.enc"
	p.LedgerPath = "/nonexistent/should-not-be-opened/ledger.jsonl"
	return p
}

func TestFloorHoldsAgainstBisection(t *testing.T) {
	pol := loadTemplate(t)
	for _, tt := range []struct{ attr, value string }{
		{"dob", "1994-03-02"},
		{"dob", "1900-01-01"}, // domain edge
		{"dob", "2026-12-14"}, // today
		{"salary", "1500000"},
		{"salary", "0"},
		{"country", "IN"},
		{"country", "ZA"},
	} {
		t.Run(tt.attr+"="+tt.value, func(t *testing.T) {
			rep, err := Run(pol, Options{Attr: tt.attr, Value: tt.value, Audit: true, Now: now})
			if err != nil {
				t.Fatal(err)
			}
			if !rep.Held() {
				t.Fatalf("floor breached: %d left, floor %d", rep.Remaining, rep.Floor)
			}
			if !rep.Consistent {
				t.Fatal("attacker's knowledge excludes the secret: an answer was false")
			}
			last := rep.Steps[len(rep.Steps)-1]
			if last.Answered {
				t.Fatalf("the run should end in refusals, last step: %+v", last)
			}
		})
	}
}

func TestNoAuditRecoversExactValue(t *testing.T) {
	pol := loadTemplate(t)
	for _, tt := range []struct {
		attr, value string
		maxAsked    int
	}{
		{"dob", "1994-03-02", 16},
		{"salary", "1500000", 27},
		{"country", "DE", 5},
	} {
		rep, err := Run(pol, Options{Attr: tt.attr, Value: tt.value, Audit: false, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Recovered() || !rep.Consistent {
			t.Fatalf("%s: no-audit run did not recover the value: %d left (%s)", tt.attr, rep.Remaining, rep.Known)
		}
		if !strings.Contains(rep.Known, tt.value) {
			t.Fatalf("%s: known = %q, want it to name %s", tt.attr, rep.Known, tt.value)
		}
		if rep.Asked() > tt.maxAsked {
			t.Fatalf("%s: took %d questions, want <= %d", tt.attr, rep.Asked(), tt.maxAsked)
		}
		if rep.Held() {
			t.Fatalf("%s: a no-audit run should breach the real floor", tt.attr)
		}
	}
}

func TestBoolFloorOne(t *testing.T) {
	// licensed_driver has floor 1 in the template: disclosure is permitted.
	rep, err := Run(loadTemplate(t), Options{Attr: "licensed_driver", Value: "true", Audit: true, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Recovered() || len(rep.Steps) != 1 || !rep.Steps[0].Answered {
		t.Fatalf("bool with floor 1 should be answered outright: %+v", rep.Steps)
	}
}

func TestRejectsBadInput(t *testing.T) {
	pol := loadTemplate(t)
	cases := []struct{ attr, value, want string }{
		{"age", "30", "derived from dob"},
		{"height", "1", "unknown attribute"},
		{"dob", "2999-01-01", "outside the declared domain"},
		{"country", "XX", "not one of"},
	}
	for _, c := range cases {
		_, err := Run(pol, Options{Attr: c.attr, Value: c.value, Audit: true, Now: now})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("Run(%s=%s) = %v, want error containing %q", c.attr, c.value, err, c.want)
		}
	}
}

func TestRandomValueInDomain(t *testing.T) {
	pol := loadTemplate(t)
	for i := 0; i < 50; i++ {
		for _, attr := range []string{"dob", "salary", "country", "licensed_driver"} {
			v, err := RandomValue(pol, attr, now)
			if err != nil {
				t.Fatal(err)
			}
			a := pol.Schema.Attrs[attr]
			enc, err := a.Parse(v)
			if err != nil || !a.Domain(pol.Schema, now).Contains(enc) {
				t.Fatalf("%s: random value %q outside the domain (%v)", attr, v, err)
			}
		}
	}
}
