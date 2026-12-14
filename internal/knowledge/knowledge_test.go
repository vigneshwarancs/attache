package knowledge

import (
	"math"
	"math/rand"
	"testing"

	"github.com/vigneshwarancs/attache/internal/interval"
)

func TestDecide(t *testing.T) {
	k := interval.Range(0, 99) // 100 possible values
	tests := []struct {
		name    string
		q       interval.Set
		floor   uint64
		allowed bool
		branch  string
	}{
		{"even split", interval.Range(0, 49), 10, true, ""},
		{"yes too narrow", interval.Range(0, 4), 10, false, "yes"},
		{"no too narrow", interval.Range(0, 94), 10, false, "no"},
		{"exactly at floor", interval.Range(0, 9), 10, true, ""},
		{"point question", interval.Point(42), 2, false, "yes"},
		{"floor 1 allows anything", interval.Point(42), 1, true, ""},
		// Branches the counterparty already knows are impossible reveal
		// nothing, so they never trigger a refusal.
		{"already known yes", interval.Range(-50, 200), 10, true, ""},
		{"already known no", interval.Range(500, 600), 10, true, ""},
	}
	for _, tt := range tests {
		v := Decide(k, tt.q, tt.floor)
		if v.Allowed != tt.allowed || v.Branch != tt.branch {
			t.Errorf("%s: allowed=%t branch=%q, want %t %q", tt.name, v.Allowed, v.Branch, tt.allowed, tt.branch)
		}
	}
}

// TestFloorNeverBreached plays random adversaries against random secrets and
// checks that knowledge never drops below the floor, whatever is asked.
func TestFloorNeverBreached(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	const domainHi = 499
	dom := interval.Range(0, domainHi)
	for trial := 0; trial < 300; trial++ {
		floor := uint64(1 + r.Intn(60))
		secret := int64(r.Intn(domainHi + 1))
		st := NewState()
		for q := 0; q < 80; q++ {
			region := randomRegion(r, domainHi)
			k := st.Known("*", "x", dom)
			v := Decide(k, region, floor)
			if !v.Allowed {
				continue
			}
			c := region
			if !region.Contains(secret) {
				c = dom.Subtract(region)
			}
			st.Record("*", "x", c)
			after := st.Known("*", "x", dom)
			if after.Size() < floor {
				t.Fatalf("trial %d: knowledge %v (size %d) below floor %d", trial, after, after.Size(), floor)
			}
			if !after.Contains(secret) {
				t.Fatalf("trial %d: knowledge %v excludes the secret %d", trial, after, secret)
			}
		}
	}
}

func randomRegion(r *rand.Rand, hi int) interval.Set {
	switch r.Intn(3) {
	case 0: // threshold, the binary-search adversary
		return interval.Range(0, int64(r.Intn(hi+1)))
	case 1: // window
		a, b := int64(r.Intn(hi+1)), int64(r.Intn(hi+1))
		if a > b {
			a, b = b, a
		}
		return interval.Range(a, b)
	default: // scattered points
		var pts []int64
		for i := 0; i < 1+r.Intn(30); i++ {
			pts = append(pts, int64(r.Intn(hi+1)))
		}
		return interval.Points(pts...)
	}
}

func TestStateIntersectsAndScopes(t *testing.T) {
	dom := interval.Range(0, 99)
	st := NewState()
	if st.Disclosed("a", "x") || !st.Known("a", "x", dom).Equal(dom) {
		t.Fatal("fresh state must know nothing")
	}
	st.Record("a", "x", interval.Range(0, 60))
	st.Record("a", "x", interval.Range(40, 1000))
	if got := st.Known("a", "x", dom); !got.Equal(interval.Range(40, 60)) {
		t.Fatalf("known = %v", got)
	}
	if st.Disclosed("b", "x") || st.Disclosed("a", "y") {
		t.Fatal("scopes and attributes must be independent")
	}
	// A domain that grows (max: today) must not widen what was learned.
	if got := st.Known("a", "x", interval.Range(0, 200)); !got.Equal(interval.Range(40, 60)) {
		t.Fatalf("known after domain growth = %v", got)
	}
}

func TestBits(t *testing.T) {
	tests := []struct {
		before, after uint64
		want          float64
	}{
		{100, 50, 1},
		{100, 100, 0},
		{100, 25, 2},
		{100, 0, 0},
		{10, 20, 0},
	}
	for _, tt := range tests {
		if got := Bits(tt.before, tt.after); math.Abs(got-tt.want) > 1e-9 {
			t.Errorf("Bits(%d, %d) = %f, want %f", tt.before, tt.after, got, tt.want)
		}
	}
}
