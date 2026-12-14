// Package ledger is the tamper-evident, append-only record of every question
// asked and every answer given. It is also the source of truth for what each
// counterparty knows: the auditor's state is rebuilt by replaying it.
//
// Each record's hash commits to the previous record's hash (so edits,
// reorders and deletions in the middle break the chain) and is signed with
// the principal's key (so the chain cannot be rewritten wholesale by someone
// who can edit the file but does not hold the vault passphrase). Truncation
// of the tail is caught separately, by the head recorded in the vault.
//
// Adapted from Airlock's ledger.
package ledger

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vigneshwarancs/attache/internal/interval"
)

// GenesisHash is the prev_hash of the first record.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

const recordDomain = "attache/ledger/v1\n"

// Event kinds.
const (
	KindAnswer  = "answer"
	KindRefusal = "refusal"
)

// Event is the payload of one record.
//
// For answers, Constraint is what the counterparty learned: the set of base
// attribute values consistent with the answer, bounded by the domain at the
// time. Replaying the constraints reconstructs every counterparty's
// knowledge. Note that the ledger therefore records what was disclosed —
// which is, by definition, already known to someone else.
type Event struct {
	Kind         string        `json:"kind"`
	Counterparty string        `json:"counterparty"`
	Question     string        `json:"question"`
	Attr         string        `json:"attr,omitempty"`
	Answer       *bool         `json:"answer,omitempty"`
	Constraint   *interval.Set `json:"constraint,omitempty"`
	BitsMilli    int64         `json:"bits_milli,omitempty"`
	Reason       string        `json:"reason,omitempty"`
	Nonce        string        `json:"nonce,omitempty"`
}

// Record is one line of the ledger.
type Record struct {
	Seq      int64  `json:"seq"`
	TS       string `json:"ts"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
	Sig      string `json:"sig"`
	Event    Event  `json:"event"`
}

// Ledger appends signed records. The caller serializes access; across
// processes the broker holds a file lock.
type Ledger struct {
	f    *os.File
	priv ed25519.PrivateKey
	seq  int64
	prev string
	now  func() time.Time
}

// Open resumes the ledger at path, continuing from the given last record.
// Callers verify the existing chain with Verify before opening for append.
func Open(path string, priv ed25519.PrivateKey, lastSeq int64, lastHash string, now func() time.Time) (*Ledger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("ledger dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open ledger: %w", err)
	}
	if lastHash == "" {
		lastHash = GenesisHash
	}
	return &Ledger{f: f, priv: priv, seq: lastSeq, prev: lastHash, now: now}, nil
}

// Append writes and fsyncs one record.
func (l *Ledger) Append(ev Event) (Record, error) {
	rec := Record{
		Seq:      l.seq + 1,
		TS:       l.now().UTC().Format(time.RFC3339Nano),
		PrevHash: l.prev,
		Event:    ev,
	}
	h, err := hashRecord(rec)
	if err != nil {
		return Record{}, err
	}
	rec.Hash = h
	rec.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(l.priv, []byte(recordDomain+h)))

	line, err := json.Marshal(rec)
	if err != nil {
		return Record{}, err
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return Record{}, fmt.Errorf("append ledger: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return Record{}, fmt.Errorf("sync ledger: %w", err)
	}
	l.seq, l.prev = rec.Seq, rec.Hash
	return rec, nil
}

// Close closes the file.
func (l *Ledger) Close() error { return l.f.Close() }

func hashRecord(r Record) (string, error) {
	body, err := json.Marshal(r.Event)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	fmt.Fprintf(h, "%d\n%s\n%s\n", r.Seq, r.TS, r.PrevHash)
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Read loads every record. A missing file is an empty ledger.
func Read(path string) ([]Record, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return decode(f)
}

func decode(r io.Reader) ([]Record, error) {
	var out []Record
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(text), &rec); err != nil {
			return out, fmt.Errorf("ledger line %d is corrupt: %w", line, err)
		}
		out = append(out, rec)
	}
	return out, sc.Err()
}

// Break describes where verification failed.
type Break struct {
	Seq    int64
	Reason string
}

func (b *Break) Error() string { return fmt.Sprintf("seq %d: %s", b.Seq, b.Reason) }

// Verify walks the chain: sequence numbers, links, content hashes and
// signatures. It returns the number of records verified before any break.
func Verify(recs []Record, pub ed25519.PublicKey) (int, error) {
	prev := GenesisHash
	for i, r := range recs {
		want := int64(i + 1)
		if r.Seq != want {
			return i, &Break{r.Seq, fmt.Sprintf("expected seq %d (records missing or reordered)", want)}
		}
		if r.PrevHash != prev {
			return i, &Break{r.Seq, "prev_hash does not match the previous record (chain broken)"}
		}
		h, err := hashRecord(r)
		if err != nil {
			return i, err
		}
		if h != r.Hash {
			return i, &Break{r.Seq, "content does not match its hash (record was modified)"}
		}
		sig, err := base64.StdEncoding.DecodeString(r.Sig)
		if err != nil || !ed25519.Verify(pub, []byte(recordDomain+r.Hash), sig) {
			return i, &Break{r.Seq, "signature does not verify (record not written by this vault's key)"}
		}
		prev = r.Hash
	}
	return len(recs), nil
}
