package vault

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fastKDF keeps tests quick; production uses DefaultKDF.
var fastKDF = KDF{Time: 1, MemoryKiB: 64, Threads: 1}

var pass = []byte("correct horse battery staple")

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "vault.enc")
	v, err := Create(path, pass, fastKDF)
	if err != nil {
		t.Fatal(err)
	}
	v.C.Values["dob"] = "1994-03-02"
	v.C.LedgerHead = Head{Seq: 7, Hash: "abc"}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}

	got, err := Open(path, pass)
	if err != nil {
		t.Fatal(err)
	}
	if got.C.Values["dob"] != "1994-03-02" || got.C.LedgerHead.Seq != 7 {
		t.Fatalf("contents = %+v", got.C)
	}
	if !got.PublicKey().Equal(v.PublicKey()) {
		t.Fatal("signing key changed across save/open")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("vault mode = %v, want 0600", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "1994") {
		t.Fatal("plaintext value found in the vault file")
	}
}

func TestWrongPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.enc")
	if _, err := Create(path, pass, fastKDF); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, []byte("not the passphrase at all")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("err = %v, want ErrDecrypt", err)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(f *file)
	}{
		{"ciphertext", func(f *file) { f.Ciphertext[0] ^= 1 }},
		{"nonce", func(f *file) { f.Nonce[0] ^= 1 }},
		// Lowering the KDF cost in the header must not yield a vault that
		// opens: the header is authenticated.
		{"kdf downgrade", func(f *file) { f.Header.Params.Time = 2 }},
		{"salt", func(f *file) { f.Header.Salt[0] ^= 1 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "vault.enc")
			if _, err := Create(path, pass, fastKDF); err != nil {
				t.Fatal(err)
			}
			raw, _ := os.ReadFile(path)
			var f file
			if err := json.Unmarshal(raw, &f); err != nil {
				t.Fatal(err)
			}
			tt.mutate(&f)
			out, _ := json.Marshal(f)
			if err := os.WriteFile(path, out, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(path, pass); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("err = %v, want ErrDecrypt", err)
			}
		})
	}
}

func TestCreateGuards(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.enc")
	if _, err := Create(path, []byte("short"), fastKDF); err == nil {
		t.Error("short passphrase must be rejected")
	}
	if _, err := Create(path, pass, KDF{Time: 0, MemoryKiB: 64, Threads: 1}); err == nil {
		t.Error("zero KDF time must be rejected")
	}
	if _, err := Create(path, pass, fastKDF); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(path, pass, fastKDF); !errors.Is(err, ErrExists) {
		t.Fatalf("second Create = %v, want ErrExists", err)
	}
}

func TestOpenRejectsAbsurdKDF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.enc")
	if _, err := Create(path, pass, fastKDF); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var f file
	_ = json.Unmarshal(raw, &f)
	f.Header.Params.MemoryKiB = maxMemoryKiB + 1
	out, _ := json.Marshal(f)
	_ = os.WriteFile(path, out, 0o600)
	if _, err := Open(path, pass); err == nil || !strings.Contains(err.Error(), "unsupported KDF") {
		t.Fatalf("err = %v, want a KDF bounds error before any allocation", err)
	}
}

func TestSaveUsesFreshNonce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.enc")
	v, err := Create(path, pass, fastKDF)
	if err != nil {
		t.Fatal(err)
	}
	read := func() []byte {
		raw, _ := os.ReadFile(path)
		var f file
		_ = json.Unmarshal(raw, &f)
		return f.Nonce
	}
	first := read()
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if string(first) == string(read()) {
		t.Fatal("nonce reused across saves")
	}
}
