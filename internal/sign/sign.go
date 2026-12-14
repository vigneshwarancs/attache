// Package sign produces and verifies signed answer envelopes.
//
// An envelope is an Ed25519 signature over the canonical JSON encoding of a
// fixed-order Claim struct, prefixed with a domain-separation string so a
// signature over an answer can never be replayed as a signature over
// anything else Attaché signs (such as a ledger record).
//
// What a signature means, precisely: the holder of this key asserted this
// answer to this counterparty at this time. It is accountability, not proof
// that the predicate holds over issuer-certified data.
package sign

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const answerDomain = "attache/answer/v1\n"

// KeyPrefix marks an encoded public key.
const KeyPrefix = "ed25519:"

// Claim is the signed content of an answer.
type Claim struct {
	V            int    `json:"v"`
	IssuerKey    string `json:"issuer_key"`
	Principal    string `json:"principal"`
	Counterparty string `json:"counterparty"`
	Question     string `json:"question"`
	Answer       bool   `json:"answer"`
	Nonce        string `json:"nonce,omitempty"`
	IssuedAt     string `json:"issued_at"`
	ExpiresAt    string `json:"expires_at"`
	LedgerSeq    int64  `json:"ledger_seq"`
}

// Envelope is a claim plus its signature.
type Envelope struct {
	Claim
	Sig string `json:"sig"`
}

// FormatPublicKey encodes a key as "ed25519:<base64>".
func FormatPublicKey(pub ed25519.PublicKey) string {
	return KeyPrefix + base64.StdEncoding.EncodeToString(pub)
}

// ParsePublicKey decodes "ed25519:<base64>".
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, KeyPrefix) {
		return nil, fmt.Errorf("public key must start with %q", KeyPrefix)
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, KeyPrefix))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("public key is not a valid ed25519 key")
	}
	return ed25519.PublicKey(b), nil
}

func signingBytes(c Claim) ([]byte, error) {
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return append([]byte(answerDomain), body...), nil
}

// Sign fills in the issuer key and signs the claim.
func Sign(priv ed25519.PrivateKey, c Claim) (Envelope, error) {
	c.V = 1
	c.IssuerKey = FormatPublicKey(priv.Public().(ed25519.PublicKey))
	msg, err := signingBytes(c)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{Claim: c, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))}, nil
}

// Verification errors.
var (
	ErrBadSignature = errors.New("signature does not verify")
	ErrWrongIssuer  = errors.New("signed by a different key than the one pinned")
	ErrExpired      = errors.New("answer has expired")
)

// Verify checks the signature against the pinned key and that the answer has
// not expired at time now. The pinned key is required: verifying against the
// key embedded in the envelope would only prove the envelope is
// self-consistent, not who issued it.
func Verify(env Envelope, pinned ed25519.PublicKey, now time.Time) error {
	if env.V != 1 {
		return fmt.Errorf("unsupported envelope version %d", env.V)
	}
	if env.IssuerKey != FormatPublicKey(pinned) {
		return ErrWrongIssuer
	}
	sig, err := base64.StdEncoding.DecodeString(env.Sig)
	if err != nil {
		return ErrBadSignature
	}
	msg, err := signingBytes(env.Claim)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pinned, msg, sig) {
		return ErrBadSignature
	}
	exp, err := time.Parse(time.RFC3339, env.ExpiresAt)
	if err != nil {
		return fmt.Errorf("expires_at: %w", err)
	}
	if now.After(exp) {
		return fmt.Errorf("%w at %s", ErrExpired, env.ExpiresAt)
	}
	return nil
}
