package ledger

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vigneshwarancs/attache/internal/interval"
)

func fixedNow() time.Time { return time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC) }

func write(t *testing.T, path string, priv ed25519.PrivateKey, n int) {
	t.Helper()
	l, err := Open(path, priv, 0, "", fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	yes := true
	c := interval.Range(0, 100)
	for i := 0; i < n; i++ {
		if _, err := l.Append(Event{Kind: KindAnswer, Counterparty: "a", Question: "x >= 1", Attr: "x", Answer: &yes, Constraint: &c}); err != nil {
			t.Fatal(err)
		}
	}
}

func setup(t *testing.T, n int) (string, ed25519.PrivateKey) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	write(t, path, priv, n)
	return path, priv
}

func pubOf(p ed25519.PrivateKey) ed25519.PublicKey { return p.Public().(ed25519.PublicKey) }

func TestChainVerifies(t *testing.T) {
	path, priv := setup(t, 5)
	recs, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := Verify(recs, pubOf(priv)); err != nil || n != 5 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	if recs[2].Event.Constraint == nil || !recs[2].Event.Constraint.Equal(interval.Range(0, 100)) {
		t.Fatalf("constraint did not round-trip: %+v", recs[2].Event)
	}

	// Resuming continues the chain.
	l, err := Open(path, priv, recs[4].Seq, recs[4].Hash, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(Event{Kind: KindRefusal, Counterparty: "b", Question: "q", Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	recs, _ = Read(path)
	if n, err := Verify(recs, pubOf(priv)); err != nil || n != 6 {
		t.Fatalf("after resume: %d, %v", n, err)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(recs []Record) []Record
		wantSeq int64
	}{
		{"edit answer", func(r []Record) []Record {
			no := false
			r[2].Event.Answer = &no
			return r
		}, 3},
		{"widen constraint", func(r []Record) []Record {
			wide := interval.Range(0, 1000)
			r[1].Event.Constraint = &wide
			return r
		}, 2},
		{"delete middle", func(r []Record) []Record { return append(r[:2], r[3:]...) }, 4},
		{"reorder", func(r []Record) []Record { r[1], r[2] = r[2], r[1]; return r }, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, priv := setup(t, 5)
			recs, _ := Read(path)
			recs = tt.mutate(recs)
			_, err := Verify(recs, pubOf(priv))
			var br *Break
			if !errors.As(err, &br) {
				t.Fatalf("Verify = %v, want a Break", err)
			}
			if br.Seq != tt.wantSeq {
				t.Fatalf("break at seq %d, want %d (%v)", br.Seq, tt.wantSeq, err)
			}
		})
	}
}

func TestRewrittenChainFailsSignature(t *testing.T) {
	// An attacker who can edit the file can recompute every hash, but cannot
	// sign with the vault's key.
	path, priv := setup(t, 3)
	_, attacker, _ := ed25519.GenerateKey(nil)
	forged := filepath.Join(t.TempDir(), "forged.jsonl")
	write(t, forged, attacker, 3)

	recs, _ := Read(forged)
	_, err := Verify(recs, pubOf(priv))
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("forged chain: %v", err)
	}
	orig, _ := Read(path)
	if _, err := Verify(orig, pubOf(priv)); err != nil {
		t.Fatal(err)
	}
}

func TestCorruptLine(t *testing.T) {
	path, _ := setup(t, 2)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString("{not json\n")
	f.Close()
	if _, err := Read(path); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("Read = %v", err)
	}
}

func TestMissingLedgerIsEmpty(t *testing.T) {
	recs, err := Read(filepath.Join(t.TempDir(), "none.jsonl"))
	if err != nil || len(recs) != 0 {
		t.Fatalf("Read = %v, %v", recs, err)
	}
	b, _ := json.Marshal(Event{Kind: KindRefusal})
	if strings.Contains(string(b), "constraint") {
		t.Fatal("refusals must not carry a constraint field")
	}
}
