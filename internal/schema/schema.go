// Package schema defines the attributes Attaché can be asked about and how
// each one is encoded as an integer domain.
//
// Dates are days since 1970-01-01, integers are themselves, enums are an
// index into their declared values, and booleans are 0 or 1. Encoding every
// type the same way is what lets the auditor treat all of them with one
// piece of set arithmetic.
package schema

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/vigneshwarancs/attache/internal/interval"
)

// Type is an attribute's value type.
type Type string

const (
	Date Type = "date"
	Int  Type = "int"
	Enum Type = "enum"
	Bool Type = "bool"
)

// DateLayout is the only accepted date format.
const DateLayout = "2006-01-02"

// Attribute is a base attribute that holds a value in the vault.
type Attribute struct {
	Name string
	Type Type

	// Min and Max bound the domain for Date and Int. For Date, MaxToday
	// means "up to today in the schema's timezone" and Max is ignored.
	Min      int64
	Max      int64
	MaxToday bool

	// Values are the enum members; the encoding is the index.
	Values []string

	// Floor is the minimum number of values a counterparty must still
	// consider possible. 1 means the attribute may be fully disclosed.
	Floor uint64
}

// DerivedKind is how a derived attribute is computed.
type DerivedKind string

// AgeYears derives whole years of age from a date of birth.
const AgeYears DerivedKind = "age_years"

// Derived is a view over a base attribute. Questions about it are compiled
// into regions of the base attribute, so floors and budgets are always
// enforced on the base.
type Derived struct {
	Name string
	From string
	Kind DerivedKind
}

// Schema is the full set of attributes plus the timezone that defines
// "today".
type Schema struct {
	Attrs   map[string]*Attribute
	Derived map[string]*Derived
	Loc     *time.Location
}

// Lookup resolves a name to its base attribute and, when the name is a
// derived view, the derivation.
func (s *Schema) Lookup(name string) (*Attribute, *Derived, error) {
	if a, ok := s.Attrs[name]; ok {
		return a, nil, nil
	}
	if d, ok := s.Derived[name]; ok {
		return s.Attrs[d.From], d, nil
	}
	return nil, nil, fmt.Errorf("unknown attribute %q", name)
}

// Today is the current day number in the schema's timezone.
func (s *Schema) Today(now time.Time) int64 {
	loc := s.Loc
	if loc == nil {
		loc = time.UTC
	}
	y, m, d := now.In(loc).Date()
	return DayNumber(y, m, d)
}

// Domain is every value the attribute can take at time now.
func (a *Attribute) Domain(s *Schema, now time.Time) interval.Set {
	switch a.Type {
	case Enum:
		return interval.Range(0, int64(len(a.Values))-1)
	case Bool:
		return interval.Range(0, 1)
	}
	hi := a.Max
	if a.Type == Date && a.MaxToday {
		hi = s.Today(now)
	}
	return interval.Range(a.Min, hi)
}

// Parse encodes a literal for this attribute's type.
func (a *Attribute) Parse(lit string) (int64, error) {
	switch a.Type {
	case Date:
		return ParseDate(lit)
	case Int:
		return ParseInt(lit)
	case Bool:
		switch strings.ToLower(lit) {
		case "true":
			return 1, nil
		case "false":
			return 0, nil
		}
		return 0, fmt.Errorf("%s: %q is not true or false", a.Name, lit)
	case Enum:
		for i, v := range a.Values {
			if v == lit {
				return int64(i), nil
			}
		}
		return 0, fmt.Errorf("%s: %q is not one of %s", a.Name, lit, strings.Join(a.Values, ", "))
	}
	return 0, fmt.Errorf("%s: unsupported type %q", a.Name, a.Type)
}

// Format renders an encoded value as a literal.
func (a *Attribute) Format(v int64) string {
	switch a.Type {
	case Date:
		return FormatDate(v)
	case Bool:
		if v == 0 {
			return "false"
		}
		return "true"
	case Enum:
		if v >= 0 && v < int64(len(a.Values)) {
			return a.Values[v]
		}
		return fmt.Sprintf("#%d", v)
	}
	return strconv.FormatInt(v, 10)
}

// FormatSize renders a count of values in the attribute's natural unit.
func (a *Attribute) FormatSize(n uint64) string {
	switch a.Type {
	case Date:
		if n == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", n)
	case Int:
		if n == 1 {
			return "1 value"
		}
		return fmt.Sprintf("%d values", n)
	}
	if n == 1 {
		return "1 value"
	}
	return fmt.Sprintf("%d values", n)
}

// FormatRegion renders a set of this attribute's values relative to its
// domain, e.g. "dob <= 2008-12-11" or "country in [DE, FR]".
func (a *Attribute) FormatRegion(set, domain interval.Set) string {
	if set.Empty() {
		return a.Name + " in []"
	}
	if set.Equal(domain) {
		return a.Name + " is unconstrained"
	}
	if a.Type == Enum || a.Type == Bool {
		var vals []string
		for _, iv := range set.Intervals() {
			for v := iv.Lo; v <= iv.Hi; v++ {
				vals = append(vals, a.Format(v))
			}
		}
		if len(vals) == 1 {
			return a.Name + " == " + vals[0]
		}
		return a.Name + " in [" + strings.Join(vals, ", ") + "]"
	}

	var parts []string
	for _, iv := range set.Intervals() {
		lo, hi := a.Format(iv.Lo), a.Format(iv.Hi)
		switch {
		case iv.Lo == iv.Hi:
			parts = append(parts, a.Name+" == "+lo)
		case !domain.Empty() && iv.Lo <= domain.Min():
			parts = append(parts, a.Name+" <= "+hi)
		case !domain.Empty() && iv.Hi >= domain.Max():
			parts = append(parts, a.Name+" >= "+lo)
		default:
			parts = append(parts, a.Name+" between "+lo+" and "+hi)
		}
	}
	return strings.Join(parts, " or ")
}

// DayNumber is the number of days from 1970-01-01 to the given date.
func DayNumber(y int, m time.Month, d int) int64 {
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Unix() / 86400
}

// FromDayNumber is the inverse of DayNumber.
func FromDayNumber(n int64) time.Time {
	return time.Unix(n*86400, 0).UTC()
}

// ParseDate parses YYYY-MM-DD into a day number. Out-of-range components
// such as 2026-02-30 are rejected rather than normalized.
func ParseDate(s string) (int64, error) {
	t, err := time.Parse(DateLayout, s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a date (want YYYY-MM-DD)", s)
	}
	return DayNumber(t.Date()), nil
}

// FormatDate renders a day number as YYYY-MM-DD.
func FormatDate(n int64) string { return FromDayNumber(n).Format(DateLayout) }

// ParseInt parses a base-10 integer. Underscores may group digits.
func ParseInt(s string) (int64, error) {
	v, err := strconv.ParseInt(strings.ReplaceAll(s, "_", ""), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q is not an integer", s)
	}
	return v, nil
}

// IsLeap reports whether y is a Gregorian leap year.
func IsLeap(y int) bool { return y%4 == 0 && (y%100 != 0 || y%400 == 0) }

// Birthday is the day number on which someone born on day dob turns n.
// Leap-day birthdays fall on 1 March in non-leap years (the UK convention).
// Birthday is non-decreasing in dob, which is what makes "age >= n" a
// prefix of the date-of-birth domain.
func Birthday(dob int64, n int) int64 {
	y, m, d := FromDayNumber(dob).Date()
	y += n
	if m == time.February && d == 29 && !IsLeap(y) {
		return DayNumber(y, time.March, 1)
	}
	return DayNumber(y, m, d)
}
