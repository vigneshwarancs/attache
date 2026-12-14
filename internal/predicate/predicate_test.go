package predicate

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vigneshwarancs/attache/internal/interval"
	"github.com/vigneshwarancs/attache/internal/schema"
)

func testSchema() *schema.Schema {
	s := &schema.Schema{
		Attrs: map[string]*schema.Attribute{
			"dob":     {Name: "dob", Type: schema.Date, Min: mustDate("1900-01-01"), MaxToday: true, Floor: 365},
			"salary":  {Name: "salary", Type: schema.Int, Min: 0, Max: 1000, Floor: 10},
			"country": {Name: "country", Type: schema.Enum, Values: []string{"IN", "US", "DE", "FR"}, Floor: 2},
			"flag":    {Name: "flag", Type: schema.Bool, Floor: 1},
		},
		Derived: map[string]*schema.Derived{"age": {Name: "age", From: "dob", Kind: schema.AgeYears}},
		Loc:     time.UTC,
	}
	return s
}

func mustDate(s string) int64 {
	d, err := schema.ParseDate(s)
	if err != nil {
		panic(err)
	}
	return d
}

func TestParse(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"age >= 18", "age >= 18"},
		{"age>=18", "age >= 18"},
		{"  dob   <   1995-01-01 ", "dob < 1995-01-01"},
		{"salary between 100 and 200", "salary between 100 and 200"},
		{"country in [DE,FR , IT]", "country in [DE, FR, IT]"},
		{`country in ["DE"]`, "country in [DE]"},
		{"flag == true", "flag == true"},
		{"x != -5", "x != -5"},
		{"salary <= 1_000", "salary <= 1_000"},
	}
	for _, tt := range tests {
		q, err := Parse(tt.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", tt.in, err)
			continue
		}
		if q.String() != tt.want {
			t.Errorf("Parse(%q) = %q, want %q", tt.in, q.String(), tt.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	tests := []string{
		"",
		"age",
		"age >=",
		"age = 18",
		"age ! 18",
		">= 18",
		"age >= 18 extra",
		"age >= 18 and age < 30",
		"country in DE",
		"country in [DE",
		"country in [DE FR]",
		"country in []",
		"salary between 1",
		"salary between 1 or 2",
		`country in ["DE]`,
		"age >= 18; drop",
		strings.Repeat("a", MaxQuestionLen+1),
		"country in [" + strings.Repeat("A,", MaxInItems+1) + "A]",
	}
	for _, in := range tests {
		if _, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) should fail", clipTest(in))
		}
	}
}

func clipTest(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

func compile(t *testing.T, q string, now time.Time) Compiled {
	t.Helper()
	pq, err := Parse(q)
	if err != nil {
		t.Fatalf("Parse(%q): %v", q, err)
	}
	c, err := Compile(pq, testSchema(), now)
	if err != nil {
		t.Fatalf("Compile(%q): %v", q, err)
	}
	return c
}

func TestCompileBase(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		q    string
		want interval.Set
	}{
		{"salary < 100", interval.Range(0, 99)},
		{"salary <= 100", interval.Range(0, 100)},
		{"salary > 100", interval.Range(101, 1000)},
		{"salary >= 100", interval.Range(100, 1000)},
		{"salary == 100", interval.Point(100)},
		{"salary != 100", interval.Range(0, 99).Union(interval.Range(101, 1000))},
		{"salary between 10 and 20", interval.Range(10, 20)},
		{"salary in [1, 3, 2]", interval.Range(1, 3)},
		{"salary < 0", interval.Set{}},
		{"salary > 5000", interval.Set{}},
		{"salary >= -5000", interval.Range(0, 1000)},
		{"country in [DE, IN]", interval.Points(0, 2)},
		{"country != US", interval.Points(0, 2, 3)},
		{"flag == true", interval.Point(1)},
		{"dob < 1900-01-02", interval.Point(mustDate("1900-01-01"))},
	}
	for _, tt := range tests {
		c := compile(t, tt.q, now)
		if !c.Region.Equal(tt.want) {
			t.Errorf("%s: region %v, want %v", tt.q, c.Region, tt.want)
		}
	}
}

func TestCompileErrors(t *testing.T) {
	now := time.Now()
	tests := []string{
		"nope >= 1",
		"country < DE",
		"country == XX",
		"flag >= true",
		"flag == maybe",
		"salary between 20 and 10",
		"salary == abc",
		"dob < 1995-02-30",
		"dob < 95-01-01",
		"age >= -1",
		"age >= 201",
		"age >= eighteen",
		"age between 30 and 20",
	}
	for _, q := range tests {
		pq, err := Parse(q)
		if err != nil {
			t.Errorf("Parse(%q): %v (test expects a compile error)", q, err)
			continue
		}
		if _, err := Compile(pq, testSchema(), now); err == nil {
			t.Errorf("Compile(%q) should fail", q)
		}
	}
}

// ageOf is an independent reference: whole years between dob and today,
// with leap-day birthdays rolling to 1 March.
func ageOf(dob, today time.Time) int {
	age := today.Year() - dob.Year()
	bm, bd := dob.Month(), dob.Day()
	if bm == time.February && bd == 29 && !schema.IsLeap(today.Year()) {
		bm, bd = time.March, 1
	}
	if today.Month() < bm || (today.Month() == bm && today.Day() < bd) {
		age--
	}
	return age
}

func TestAgeMatchesReference(t *testing.T) {
	// Check every age operator against the reference for every birth date
	// across several years, on several "today"s including leap days.
	days := []string{"2026-12-11", "2024-02-29", "2026-02-28", "2026-03-01", "2000-01-01"}
	ops := []string{">=", ">", "<=", "<", "==", "!="}
	for _, day := range days {
		now, _ := time.Parse(schema.DateLayout, day)
		for _, n := range []int{0, 1, 17, 18, 65} {
			for _, op := range ops {
				c := compile(t, "age "+op+" "+strconv.Itoa(n), now)
				lo := schema.DayNumber(now.Year()-n-2, 1, 1)
				hi := testSchema().Today(now)
				for d := lo; d <= hi; d++ {
					a := ageOf(schema.FromDayNumber(d), now)
					want := map[string]bool{">=": a >= n, ">": a > n, "<=": a <= n, "<": a < n, "==": a == n, "!=": a != n}[op]
					if got := c.Region.Contains(d); got != want {
						t.Fatalf("today %s: age %s %d for dob %s: got %t, want %t (age %d)",
							day, op, n, schema.FormatDate(d), got, want, a)
					}
				}
			}
		}
	}
}

func TestLeapDayBirthday(t *testing.T) {
	dob := mustDate("2008-02-29")
	tests := []struct {
		today string
		adult bool
	}{
		{"2026-02-27", false},
		{"2026-02-28", false}, // non-leap year: the birthday is 1 March
		{"2026-03-01", true},
	}
	for _, tt := range tests {
		now, _ := time.Parse(schema.DateLayout, tt.today)
		if got := compile(t, "age >= 18", now).Region.Contains(dob); got != tt.adult {
			t.Errorf("born 2008-02-29, on %s: age >= 18 = %t, want %t", tt.today, got, tt.adult)
		}
	}
}

func TestTimezoneDefinesToday(t *testing.T) {
	// 2026-12-11 20:00 in New York is already 2026-12-12 in UTC.
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip("no tzdata:", err)
	}
	now := time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC)
	s := testSchema()
	s.Loc = ny
	if got := schema.FormatDate(s.Today(now)); got != "2026-12-11" {
		t.Fatalf("today in New York = %s", got)
	}
	s.Loc = time.UTC
	if got := schema.FormatDate(s.Today(now)); got != "2026-12-12" {
		t.Fatalf("today in UTC = %s", got)
	}
}
