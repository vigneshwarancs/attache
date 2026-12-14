package sign

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

var issued = time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)

func claim() Claim {
	return Claim{
		Principal:    "me",
		Counterparty: "airline-xyz",
		Question:     "age >= 18",
		Answer:       true,
		Nonce:        "n-1",
		IssuedAt:     issued.Format(time.RFC3339),
		ExpiresAt:    issued.Add(10 * time.Minute).Format(time.RFC3339),
		LedgerSeq:    3,
	}
}

func TestSignVerify(t *testing.T) {
	priv := key(t)
	pub := priv.Public().(ed25519.PublicKey)
	env, err := Sign(priv, claim())
	if err != nil {
		t.Fatal(err)
	}

	// Through JSON, as a counterparty would receive it.
	b, _ := json.Marshal(env)
	var got Envelope
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if err := Verify(got, pub, issued.Add(time.Minute)); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	priv := key(t)
	pub := priv.Public().(ed25519.PublicKey)
	other := key(t).Public().(ed25519.PublicKey)
	good, err := Sign(priv, claim())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(e *Envelope)
		pinned ed25519.PublicKey
		at     time.Time
		want   error
	}{
		{"flipped answer", func(e *Envelope) { e.Answer = false }, pub, issued, ErrBadSignature},
		{"changed question", func(e *Envelope) { e.Question = "age >= 21" }, pub, issued, ErrBadSignature},
		{"changed counterparty", func(e *Envelope) { e.Counterparty = "x" }, pub, issued, ErrBadSignature},
		{"changed nonce", func(e *Envelope) { e.Nonce = "n-2" }, pub, issued, ErrBadSignature},
		{"extended expiry", func(e *Envelope) { e.ExpiresAt = "2099-01-01T00:00:00Z" }, pub, issued, ErrBadSignature},
		{"garbage sig", func(e *Envelope) { e.Sig = "!!" }, pub, issued, ErrBadSignature},
		{"wrong pinned key", func(e *Envelope) {}, other, issued, ErrWrongIssuer},
		{"swapped issuer key", func(e *Envelope) { e.IssuerKey = FormatPublicKey(other) }, other, issued, ErrBadSignature},
		{"expired", func(e *Envelope) {}, pub, issued.Add(11 * time.Minute), ErrExpired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := good
			tt.mutate(&e)
			if err := Verify(e, tt.pinned, tt.at); !errors.Is(err, tt.want) {
				t.Fatalf("Verify = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestPublicKeyEncoding(t *testing.T) {
	pub := key(t).Public().(ed25519.PublicKey)
	s := FormatPublicKey(pub)
	back, err := ParsePublicKey(s + "\n")
	if err != nil || !back.Equal(pub) {
		t.Fatalf("round trip failed: %v", err)
	}
	for _, bad := range []string{"", "ed25519:", "rsa:AAAA", "ed25519:AAAA", "ed25519:not base64!"} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("ParsePublicKey(%q) should fail", bad)
		}
	}
}
