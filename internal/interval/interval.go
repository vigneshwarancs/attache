// Package interval implements finite sets of int64 values as sorted,
// disjoint, closed intervals.
//
// Every attribute Attaché reasons about — a date, an amount, an enum index, a
// boolean — is encoded as an integer, so this one structure represents an
// attribute's domain, the region a question selects, and what a counterparty
// can still believe. Everything the disclosure auditor decides reduces to
// intersection, subtraction and counting on these sets.
package interval

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
)

// Interval is the closed range [Lo, Hi]. An interval with Lo > Hi is empty.
type Interval struct {
	Lo int64
	Hi int64
}

// Set is an immutable, normalized set of int64 values: intervals are sorted,
// non-empty, non-overlapping and non-adjacent. The zero value is the empty set.
type Set struct {
	iv []Interval
}

// New builds a normalized set from arbitrary intervals.
func New(ivs ...Interval) Set {
	in := make([]Interval, 0, len(ivs))
	for _, v := range ivs {
		if v.Lo <= v.Hi {
			in = append(in, v)
		}
	}
	if len(in) == 0 {
		return Set{}
	}
	sort.Slice(in, func(i, j int) bool { return in[i].Lo < in[j].Lo })

	out := []Interval{in[0]}
	for _, v := range in[1:] {
		last := &out[len(out)-1]
		// Merge when overlapping or adjacent. last.Hi+1 would overflow at
		// MaxInt64, but then nothing can lie beyond it anyway.
		if last.Hi == math.MaxInt64 || v.Lo <= last.Hi+1 {
			if v.Hi > last.Hi {
				last.Hi = v.Hi
			}
			continue
		}
		out = append(out, v)
	}
	return Set{iv: out}
}

// Range is the set [lo, hi]; empty when lo > hi.
func Range(lo, hi int64) Set { return New(Interval{lo, hi}) }

// Point is the single-value set {v}.
func Point(v int64) Set { return Range(v, v) }

// Points is the set of the given values.
func Points(vs ...int64) Set {
	ivs := make([]Interval, len(vs))
	for i, v := range vs {
		ivs[i] = Interval{v, v}
	}
	return New(ivs...)
}

// All is every int64.
func All() Set { return Range(math.MinInt64, math.MaxInt64) }

// Intervals returns a copy of the normalized intervals.
func (s Set) Intervals() []Interval {
	out := make([]Interval, len(s.iv))
	copy(out, s.iv)
	return out
}

// Empty reports whether the set has no values.
func (s Set) Empty() bool { return len(s.iv) == 0 }

// Min and Max return the extremes. They panic on the empty set; callers must
// check Empty first, as with indexing an empty slice.
func (s Set) Min() int64 { return s.iv[0].Lo }
func (s Set) Max() int64 { return s.iv[len(s.iv)-1].Hi }

// Size is the number of values, saturating at math.MaxUint64.
func (s Set) Size() uint64 {
	var n uint64
	for _, v := range s.iv {
		// uint64 subtraction yields the exact width even when Hi-Lo would
		// overflow int64.
		w := uint64(v.Hi) - uint64(v.Lo)
		if w == math.MaxUint64 {
			return math.MaxUint64
		}
		w++
		if n > math.MaxUint64-w {
			return math.MaxUint64
		}
		n += w
	}
	return n
}

// Contains reports whether x is in the set.
func (s Set) Contains(x int64) bool {
	i := sort.Search(len(s.iv), func(i int) bool { return s.iv[i].Hi >= x })
	return i < len(s.iv) && s.iv[i].Lo <= x
}

// Equal reports whether two sets hold the same values.
func (s Set) Equal(t Set) bool {
	if len(s.iv) != len(t.iv) {
		return false
	}
	for i := range s.iv {
		if s.iv[i] != t.iv[i] {
			return false
		}
	}
	return true
}

// Intersect returns s ∩ t.
func (s Set) Intersect(t Set) Set {
	var out []Interval
	i, j := 0, 0
	for i < len(s.iv) && j < len(t.iv) {
		a, b := s.iv[i], t.iv[j]
		lo, hi := max(a.Lo, b.Lo), min(a.Hi, b.Hi)
		if lo <= hi {
			out = append(out, Interval{lo, hi})
		}
		if a.Hi < b.Hi {
			i++
		} else {
			j++
		}
	}
	// Pieces of two normalized sets are already sorted and separated.
	return Set{iv: out}
}

// Subtract returns s \ t.
func (s Set) Subtract(t Set) Set {
	var out []Interval
	j := 0
	for _, a := range s.iv {
		for j < len(t.iv) && t.iv[j].Hi < a.Lo {
			j++
		}
		cur, done := a.Lo, false
		for k := j; k < len(t.iv); k++ {
			b := t.iv[k]
			if b.Lo > a.Hi {
				break
			}
			if b.Lo > cur {
				out = append(out, Interval{cur, b.Lo - 1})
			}
			if b.Hi >= a.Hi {
				done = true
				break
			}
			cur = b.Hi + 1 // b.Hi < a.Hi <= MaxInt64, so no overflow
		}
		if !done {
			out = append(out, Interval{cur, a.Hi})
		}
	}
	return Set{iv: out}
}

// Union returns s ∪ t.
func (s Set) Union(t Set) Set {
	return New(append(s.Intervals(), t.iv...)...)
}

// String renders the set as "{[1,3] [7,7]}" for debugging.
func (s Set) String() string {
	var b strings.Builder
	b.WriteByte('{')
	for i, v := range s.iv {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "[%d,%d]", v.Lo, v.Hi)
	}
	b.WriteByte('}')
	return b.String()
}

// MarshalJSON encodes the set as [[lo,hi],...]. The empty set is [].
func (s Set) MarshalJSON() ([]byte, error) {
	pairs := make([][2]int64, len(s.iv))
	for i, v := range s.iv {
		pairs[i] = [2]int64{v.Lo, v.Hi}
	}
	return json.Marshal(pairs)
}

// UnmarshalJSON decodes [[lo,hi],...] and normalizes it.
func (s *Set) UnmarshalJSON(b []byte) error {
	var pairs [][2]int64
	if err := json.Unmarshal(b, &pairs); err != nil {
		return err
	}
	ivs := make([]Interval, len(pairs))
	for i, p := range pairs {
		if p[0] > p[1] {
			return fmt.Errorf("interval %d: lo %d > hi %d", i, p[0], p[1])
		}
		ivs[i] = Interval{p[0], p[1]}
	}
	*s = New(ivs...)
	return nil
}
