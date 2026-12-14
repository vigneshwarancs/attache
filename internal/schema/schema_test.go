package schema

import (
	"testing"
	"time"

	"github.com/vigneshwarancs/attache/internal/interval"
)

func TestParseDate(t *testing.T) {
	for _, ok := range []string{"1970-01-01", "2024-02-29", "1900-01-01"} {
		if _, err := ParseDate(ok); err != nil {
			t.Errorf("ParseDate(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"2026-02-29", "2026-13-01", "1994-3-2", "02/03/1994", ""} {
		if _, err := ParseDate(bad); err == nil {
			t.Errorf("ParseDate(%q) should fail", bad)
		}
	}
	d, _ := ParseDate("1970-01-02")
	if d != 1 || FormatDate(d) != "1970-01-02" {
		t.Errorf("day number of 1970-01-02 = %d", d)
	}
	d, _ = ParseDate("1969-12-31")
	if d != -1 || FormatDate(d) != "1969-12-31" {
		t.Errorf("pre-epoch day number = %d", d)
	}
}

func TestBirthday(t *testing.T) {
	tests := []struct {
		dob  string
		n    int
		want string
	}{
		{"1994-03-02", 18, "2012-03-02"},
		{"2008-02-29", 18, "2026-03-01"},
		{"2008-02-29", 16, "2024-02-29"},
		{"2007-02-28", 1, "2008-02-28"},
	}
	for _, tt := range tests {
		d, _ := ParseDate(tt.dob)
		if got := FormatDate(Birthday(d, tt.n)); got != tt.want {
			t.Errorf("Birthday(%s, %d) = %s, want %s", tt.dob, tt.n, got, tt.want)
		}
	}
}

func TestFormatRegion(t *testing.T) {
	s := &Schema{Loc: time.UTC}
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	dob := &Attribute{Name: "dob", Type: Date, MaxToday: true}
	dob.Min, _ = ParseDate("1900-01-01")
	dom := dob.Domain(s, now)
	cut, _ := ParseDate("2008-12-11")
	start, _ := ParseDate("1990-01-01")

	country := &Attribute{Name: "country", Type: Enum, Values: []string{"IN", "US", "DE"}}
	cdom := country.Domain(s, now)

	tests := []struct {
		a    *Attribute
		set  interval.Set
		dom  interval.Set
		want string
	}{
		{dob, interval.Range(dom.Min(), cut), dom, "dob <= 2008-12-11"},
		{dob, interval.Range(cut, dom.Max()), dom, "dob >= 2008-12-11"},
		{dob, interval.Range(start, cut), dom, "dob between 1990-01-01 and 2008-12-11"},
		{dob, interval.Point(cut), dom, "dob == 2008-12-11"},
		{dob, dom, dom, "dob is unconstrained"},
		{country, interval.Points(0, 2), cdom, "country in [IN, DE]"},
		{country, interval.Point(1), cdom, "country == US"},
	}
	for _, tt := range tests {
		if got := tt.a.FormatRegion(tt.set, tt.dom); got != tt.want {
			t.Errorf("FormatRegion(%v) = %q, want %q", tt.set, got, tt.want)
		}
	}
}
