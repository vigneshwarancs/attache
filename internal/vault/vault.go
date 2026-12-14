// Package vault stores the principal's attribute values, the signing key and
// the ledger head in one passphrase-encrypted file.
//
// Format: a JSON header (KDF parameters, salt, nonce) and an AES-256-GCM
// ciphertext. The key is derived with Argon2id. The header is bound as
// additional authenticated data, so weakening the KDF parameters in the file
// makes decryption fail rather than silently lowering the cost of a guess.
//
// The ledger head lives here, not in the ledger, so that truncating the
// ledger — deleting recent disclosures to reset a counterparty's budget — is
// detected: the vault remembers where the chain is supposed to end, and only
// someone with the passphrase can move that mark.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
)

const (
	formatName = "attache-vault"
	formatV    = 1
	keyLen     = 32
	saltLen    = 16
)

// MinPassphraseLen is the shortest passphrase Create accepts.
const MinPassphraseLen = 12

// ErrDecrypt is returned for a wrong passphrase or a modified file; AES-GCM
// cannot tell the two apart, and neither should the error message.
var ErrDecrypt = errors.New("vault: wrong passphrase, or the file was modified")

// ErrExists is returned by Create when the vault file already exists.
var ErrExists = errors.New("vault: already exists")

// KDF holds Argon2id parameters.
type KDF struct {
	Time      uint32 `json:"t"`
	MemoryKiB uint32 `json:"m"`
	Threads   uint8  `json:"p"`
}

// DefaultKDF follows the RFC 9106 second recommendation (64 MiB, t=3).
var DefaultKDF = KDF{Time: 3, MemoryKiB: 64 * 1024, Threads: 4}

// Upper bounds on parameters read from a file, so a crafted vault cannot make
// Open allocate unbounded memory.
const (
	maxTime      = 64
	maxMemoryKiB = 4 * 1024 * 1024 // 4 GiB
)

func (k KDF) validate() error {
	if k.Time < 1 || k.Time > maxTime || k.MemoryKiB < 8 || k.MemoryKiB > maxMemoryKiB || k.Threads < 1 {
		return fmt.Errorf("vault: unsupported KDF parameters t=%d m=%d p=%d", k.Time, k.MemoryKiB, k.Threads)
	}
	return nil
}

// Head is the last ledger record the vault has seen committed.
type Head struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// Contents is the decrypted payload.
type Contents struct {
	SigningSeed []byte            `json:"signing_seed"`
	Values      map[string]string `json:"values"`
	LedgerHead  Head              `json:"ledger_head"`
}

type header struct {
	Format string `json:"format"`
	V      int    `json:"v"`
	KDF    string `json:"kdf"`
	Params KDF    `json:"params"`
	Salt   []byte `json:"salt"`
}

type file struct {
	Header     header `json:"header"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// Vault is an open, decrypted vault. The derived key is held in memory so
// that Save does not re-run Argon2id on every write.
type Vault struct {
	path string
	hdr  header
	key  []byte
	C    Contents
}

// Create makes a new vault with a fresh signing key. It refuses to overwrite.
func Create(path string, pass []byte, kdf KDF) (*Vault, error) {
	if len(pass) < MinPassphraseLen {
		return nil, fmt.Errorf("vault: passphrase must be at least %d characters", MinPassphraseLen)
	}
	if err := kdf.validate(); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrExists, path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	salt := make([]byte, saltLen)
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	hdr := header{Format: formatName, V: formatV, KDF: "argon2id", Params: kdf, Salt: salt}
	v := &Vault{
		path: path,
		hdr:  hdr,
		key:  deriveKey(pass, hdr),
		C:    Contents{SigningSeed: seed, Values: map[string]string{}},
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("vault dir: %w", err)
	}
	if err := v.Save(); err != nil {
		return nil, err
	}
	return v, nil
}

// Open decrypts an existing vault.
func Open(path string, pass []byte) (*Vault, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("open vault: %w", err)
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("vault: not a vault file: %w", err)
	}
	if f.Header.Format != formatName || f.Header.V != formatV || f.Header.KDF != "argon2id" {
		return nil, fmt.Errorf("vault: unsupported format %q v%d (%s)", f.Header.Format, f.Header.V, f.Header.KDF)
	}
	if err := f.Header.Params.validate(); err != nil {
		return nil, err
	}
	if len(f.Header.Salt) != saltLen {
		return nil, errors.New("vault: bad salt length")
	}

	key := deriveKey(pass, f.Header)
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	if len(f.Nonce) != aead.NonceSize() {
		return nil, ErrDecrypt
	}
	aad, err := json.Marshal(f.Header)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, f.Nonce, f.Ciphertext, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	var c Contents
	if err := json.Unmarshal(plain, &c); err != nil {
		return nil, fmt.Errorf("vault: corrupt contents: %w", err)
	}
	if len(c.SigningSeed) != ed25519.SeedSize {
		return nil, errors.New("vault: corrupt signing key")
	}
	if c.Values == nil {
		c.Values = map[string]string{}
	}
	return &Vault{path: path, hdr: f.Header, key: key, C: c}, nil
}

// Save re-encrypts the contents under a fresh nonce and atomically replaces
// the file.
func (v *Vault) Save() error {
	aead, err := newAEAD(v.key)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(v.C)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	aad, err := json.Marshal(v.hdr)
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(file{
		Header:     v.hdr,
		Nonce:      nonce,
		Ciphertext: aead.Seal(nil, nonce, plain, aad),
	}, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(v.path, append(out, '\n'))
}

// Path is the vault file location.
func (v *Vault) Path() string { return v.path }

// PrivateKey is the signing key.
func (v *Vault) PrivateKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(v.C.SigningSeed)
}

// PublicKey is the verification key.
func (v *Vault) PublicKey() ed25519.PublicKey {
	return v.PrivateKey().Public().(ed25519.PublicKey)
}

func deriveKey(pass []byte, h header) []byte {
	p := h.Params
	return argon2.IDKey(pass, h.Salt, p.Time, p.MemoryKiB, p.Threads, keyLen)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// writeAtomic writes to a temp file in the same directory, syncs, and
// renames over the target, so a crash leaves either the old or new vault.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".vault-*")
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after a successful rename

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("vault: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("vault: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("vault: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	return nil
}
