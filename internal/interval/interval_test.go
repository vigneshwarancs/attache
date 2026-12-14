package interval

import (
	"encoding/json"
	"math"
	"math/rand"
	"testing"
)

// oracle is a brute-force set over a small universe, used to check the
// interval arithmetic.
type oracle map[int64]bool

func (o oracle) toSet() Set {
	var ivs []Interval
	for v := range o {
		ivs = append(ivs, Interval{v, v})
	}
	return New(ivs...)
}

func fromSet(s Set) oracle {
	o := oracle{}
	for _, iv := range s.Intervals() {
		for v := iv.Lo; v <= iv.Hi; v++ {
			o[v] = true
		}
	}
	return o
}

func randOracle(r *rand.Rand, universe int64) oracle {
	o := oracle{}
	for v := int64(0); v < universe; v++ {
		if r.Intn(3) == 0 {
			o[v] = true
		}
	}
	return o
}

func equalOracle(a, b oracle) bool {
	if len(a) != len(b) {
		return false
	}
	for v := range a {
		if !b[v] {
			return false
		}
	}
	return true
}

func TestOperationsMatchOracle(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	const universe = 40
	for i := 0; i < 2000; i++ {
		a, b := randOracle(r, universe), randOracle(r, universe)
		sa, sb := a.toSet(), b.toSet()

		inter, diff, union := oracle{}, oracle{}, oracle{}
		for v := int64(0); v < universe; v++ {
			if a[v] && b[v] {
				inter[v] = true
			}
			if a[v] && !b[v] {
				diff[v] = true
			}
			if a[v] || b[v] {
				union[v] = true
			}
		}
		if got := fromSet(sa.Intersect(sb)); !equalOracle(got, inter) {
			t.Fatalf("intersect %v %v = %v", sa, sb, sa.Intersect(sb))
		}
		if got := fromSet(sa.Subtract(sb)); !equalOracle(got, diff) {
			t.Fatalf("subtract %v %v = %v", sa, sb, sa.Subtract(sb))
		}
		if got := fromSet(sa.Union(sb)); !equalOracle(got, union) {
			t.Fatalf("union %v %v = %v", sa, sb, sa.Union(sb))
		}
		if sa.Size() != uint64(len(a)) {
			t.Fatalf("size %v = %d, want %d", sa, sa.Size(), len(a))
		}
		for v := int64(-1); v <= universe; v++ {
			if sa.Contains(v) != a[v] {
				t.Fatalf("contains(%d) on %v = %t", v, sa, sa.Contains(v))
			}
		}
		assertNormalized(t, sa.Intersect(sb))
		assertNormalized(t, sa.Subtract(sb))
		assertNormalized(t, sa.Union(sb))
	}
}

func assertNormalized(t *testing.T, s Set) {
	t.Helper()
	for i, iv := range s.iv {
		if iv.Lo > iv.Hi {
			t.Fatalf("%v: empty interval at %d", s, i)
		}
		if i > 0 && s.iv[i-1].Hi+1 >= iv.Lo {
			t.Fatalf("%v: intervals %d and %d overlap or touch", s, i-1, i)
		}
	}
}

func TestNewMergesAdjacentAndOverlapping(t *testing.T) {
	tests := []struct {
		in   []Interval
		want string
	}{
		{nil, "{}"},
		{[]Interval{{5, 1}}, "{}"},
		{[]Interval{{1, 3}, {4, 6}}, "{[1,6]}"},
		{[]Interval{{1, 3}, {5, 6}}, "{[1,3] [5,6]}"},
		{[]Interval{{5, 9}, {1, 6}}, "{[1,9]}"},
		{[]Interval{{1, 10}, {2, 3}}, "{[1,10]}"},
		{[]Interval{{math.MaxInt64 - 1, math.MaxInt64}, {0, 0}, {math.MaxInt64, math.MaxInt64}}, "{[0,0] [9223372036854775806,9223372036854775807]}"},
	}
	for _, tt := range tests {
		if got := New(tt.in...).String(); got != tt.want {
			t.Errorf("New(%v) = %s, want %s", tt.in, got, tt.want)
		}
	}
}

func TestExtremes(t *testing.T) {
	all := All()
	if all.Size() != math.MaxUint64 {
		t.Errorf("All().Size() = %d, want saturation", all.Size())
	}
	if got := all.Subtract(Point(0)); got.Contains(0) || !got.Contains(math.MinInt64) || !got.Contains(math.MaxInt64) {
		t.Errorf("All minus 0 = %v", got)
	}
	if got := all.Subtract(Point(math.MaxInt64)); got.Max() != math.MaxInt64-1 {
		t.Errorf("All minus MaxInt64 = %v", got)
	}
	if got := all.Subtract(all); !got.Empty() {
		t.Errorf("All minus All = %v", got)
	}
	half := Range(math.MinInt64, -1)
	if half.Size() != 1<<63 {
		t.Errorf("negative half size = %d", half.Size())
	}
}

func TestJSONRoundTrip(t *testing.T) {
	s := New(Interval{1, 3}, Interval{7, 7}, Interval{-5, -2})
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "[[-5,-2],[1,3],[7,7]]" {
		t.Fatalf("marshal = %s", b)
	}
	var back Set
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !back.Equal(s) {
		t.Fatalf("round trip = %v, want %v", back, s)
	}
	if err := json.Unmarshal([]byte("[[3,1]]"), &back); err == nil {
		t.Fatal("reversed interval should be rejected")
	}
	empty, _ := json.Marshal(Set{})
	if string(empty) != "[]" {
		t.Fatalf("empty = %s", empty)
	}
}
