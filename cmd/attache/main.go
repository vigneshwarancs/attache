// Command attache is a disclosure broker for agent-to-agent traffic: other
// agents ask questions about you, and Attaché answers predicates — never raw
// values — within a budget that no sequence of questions can exceed.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vigneshwarancs/attache/internal/broker"
	"github.com/vigneshwarancs/attache/internal/policy"
)

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "0.1.0-alpha"

const defaultPolicy = "attache.yaml"

// exitRefused is the exit status when a question is refused. Refusals are
// expected outcomes, distinct from errors (exit 1).
const exitRefused = 2

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd, args := os.Args[1], os.Args[2:]

	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "vault":
		err = cmdVault(args)
	case "ask":
		err = cmdAsk(args)
	case "budget":
		err = cmdBudget(args)
	case "log":
		err = cmdLog(args)
	case "verify":
		err = cmdVerify(args)
	case "verify-answer":
		err = cmdVerifyAnswer(args)
	case "probe":
		err = cmdProbe(args)
	case "pubkey":
		err = cmdPubkey(args)
	case "version", "--version", "-v":
		fmt.Println("attache", Version)
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "attache: unknown command %q\n\n", cmd)
		usage()
		os.Exit(1)
	}

	var refused refusedError
	if errors.As(err, &refused) {
		os.Exit(exitRefused)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "attache:", err)
		os.Exit(1)
	}
}

// refusedError signals exit status 2 after the refusal has been printed.
type refusedError struct{}

func (refusedError) Error() string { return "refused" }

func usage() {
	fmt.Fprint(os.Stderr, `attache — a disclosure broker for agent-to-agent traffic

Usage:
  attache init [--policy attache.yaml] [--state-dir DIR]
      Write a starter policy (if missing) and create the encrypted vault.

  attache vault set [--policy FILE] <attribute> <value>
  attache vault show [--policy FILE] [--reveal]
      Manage the values other agents ask about. Values never leave the vault.

  attache ask [--policy FILE] --as <counterparty> [--nonce N] [--out FILE] [--json] '<question>'
      Ask a question as a counterparty would. Prints the answer or refusal;
      --out writes the signed answer envelope.

  attache budget [--policy FILE] [--as <counterparty>]
      Show what has been disclosed and how much headroom each attribute has.

  attache probe [--policy FILE] --attr <attribute> [--value V] [--no-audit]
      Run an adaptive attacker against your policy's floor, on a throwaway
      broker with a synthetic secret. --no-audit shows the same attack
      against an allowlist-only broker.

  attache log tail [--policy FILE] [-n 20]
  attache log show [--policy FILE] <seq>
      Inspect the ledger.

  attache verify [--policy FILE]
      Check the ledger's hash chain, signatures and (with the passphrase)
      that it has not been truncated.

  attache verify-answer [--pubkey ed25519:...] <answer.json>
      Verify a signed answer offline, as the receiving agent would.

  attache pubkey [--policy FILE]
      Print the public key counterparties should pin.

Questions:
  age >= 18
  dob < 1995-01-01
  salary between 1200000 and 1800000
  country in [DE, FR, IT]
  licensed_driver == true

The vault passphrase is read from ATTACHE_PASSPHRASE_FILE or
ATTACHE_PASSPHRASE.
`)
}

func loadPolicy(path string) (*policy.Policy, error) {
	return policy.Load(path, time.Now())
}

// passphrase reads the vault passphrase from the environment. A file is
// preferred: environment variables are visible to other processes run by
// the same user.
func passphrase() ([]byte, error) {
	if f := os.Getenv("ATTACHE_PASSPHRASE_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read ATTACHE_PASSPHRASE_FILE: %w", err)
		}
		return []byte(strings.TrimRight(string(b), "\r\n")), nil
	}
	if p := os.Getenv("ATTACHE_PASSPHRASE"); p != "" {
		return []byte(p), nil
	}
	return nil, errors.New("no passphrase: set ATTACHE_PASSPHRASE_FILE (preferred) or ATTACHE_PASSPHRASE")
}

func openBroker(policyPath string) (*broker.Broker, error) {
	pol, err := loadPolicy(policyPath)
	if err != nil {
		return nil, err
	}
	pass, err := passphrase()
	if err != nil {
		return nil, err
	}
	return broker.Open(pol, pass, broker.Options{})
}

// pubkeyPath is where init writes the public key, next to the vault.
func pubkeyPath(pol *policy.Policy) string {
	return filepath.Join(filepath.Dir(pol.VaultPath), "attache.pub")
}

// splitFlags lets flags appear after positional arguments, so
// `attache ask 'age >= 18' --as airline-xyz` works as well as the reverse.
func splitFlags(args []string, boolFlags map[string]bool) (flags, pos []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 && !isNumber(a) {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && !boolFlags[name] && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return flags, pos
}

func isNumber(s string) bool {
	s = strings.TrimPrefix(s, "-")
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
