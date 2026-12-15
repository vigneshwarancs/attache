package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/vigneshwarancs/attache/internal/broker"
	"github.com/vigneshwarancs/attache/internal/ledger"
	"github.com/vigneshwarancs/attache/internal/policy"
	"github.com/vigneshwarancs/attache/internal/probe"
	"github.com/vigneshwarancs/attache/internal/sign"
	"github.com/vigneshwarancs/attache/internal/vault"
)

// ---- init -------------------------------------------------------------------

func cmdInit(args []string) error {
	fl := flag.NewFlagSet("init", flag.ContinueOnError)
	policyPath := fl.String("policy", defaultPolicy, "policy file to create or use")
	stateDir := fl.String("state-dir", "", "where a new policy keeps the vault and ledger (default ~/.attache)")
	if err := fl.Parse(args); err != nil {
		return err
	}

	wrote := false
	if _, err := os.Stat(*policyPath); errors.Is(err, fs.ErrNotExist) {
		tmpl := policy.Template
		if *stateDir != "" {
			abs, err := filepath.Abs(*stateDir)
			if err != nil {
				return err
			}
			tmpl = strings.ReplaceAll(tmpl, "~/.attache", abs)
		}
		if err := os.WriteFile(*policyPath, []byte(tmpl), 0o644); err != nil {
			return err
		}
		wrote = true
	} else if err != nil {
		return err
	}
	pol, err := loadPolicy(*policyPath)
	if err != nil {
		return err
	}
	pass, err := passphrase()
	if err != nil {
		return err
	}
	v, err := vault.Create(pol.VaultPath, pass, vault.DefaultKDF)
	if err != nil {
		return err
	}
	pub := sign.FormatPublicKey(v.PublicKey())
	if err := os.WriteFile(pubkeyPath(pol), []byte(pub+"\n"), 0o644); err != nil {
		return err
	}

	if wrote {
		fmt.Printf("wrote    %s\n", *policyPath)
	} else {
		fmt.Printf("using    %s\n", *policyPath)
	}
	fmt.Printf("vault    %s (argon2id + aes-256-gcm)\n", pol.VaultPath)
	fmt.Printf("pubkey   %s\n", pub)
	fmt.Printf("\nnext: attache vault set dob 1994-03-02\n")
	return nil
}

// ---- vault ------------------------------------------------------------------

func cmdVault(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: attache vault set|show")
	}
	sub, args := args[0], args[1:]
	fl := flag.NewFlagSet("vault "+sub, flag.ContinueOnError)
	policyPath := fl.String("policy", defaultPolicy, "policy file")
	reveal := fl.Bool("reveal", false, "show values instead of masking them")
	flags, pos := splitFlags(args, map[string]bool{"reveal": true})
	if err := fl.Parse(flags); err != nil {
		return err
	}

	b, err := openBroker(*policyPath)
	if err != nil {
		return err
	}
	defer b.Close()

	switch sub {
	case "set":
		if len(pos) != 2 {
			return errors.New("usage: attache vault set <attribute> <value>")
		}
		if err := b.SetValue(pos[0], pos[1]); err != nil {
			return err
		}
		fmt.Printf("set %s\n", pos[0])
		return nil
	case "show":
		vals := b.Values()
		names := make([]string, 0, len(b.Schema().Attrs))
		for n := range b.Schema().Attrs {
			names = append(names, n)
		}
		sort.Strings(names)
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ATTRIBUTE\tTYPE\tVALUE")
		for _, n := range names {
			val, ok := vals[n]
			switch {
			case !ok:
				val = "(not set)"
			case !*reveal:
				val = "••••••"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", n, b.Schema().Attrs[n].Type, val)
		}
		return tw.Flush()
	}
	return fmt.Errorf("unknown vault command %q", sub)
}

// ---- ask --------------------------------------------------------------------

func cmdAsk(args []string) error {
	fl := flag.NewFlagSet("ask", flag.ContinueOnError)
	policyPath := fl.String("policy", defaultPolicy, "policy file")
	as := fl.String("as", "", "counterparty asking the question (required)")
	nonce := fl.String("nonce", "", "nonce to echo in the signed answer")
	out := fl.String("out", "", "write the signed answer envelope to this file")
	asJSON := fl.Bool("json", false, "print the result as JSON")
	flags, pos := splitFlags(args, map[string]bool{"json": true})
	if err := fl.Parse(flags); err != nil {
		return err
	}
	if *as == "" || len(pos) != 1 {
		return errors.New("usage: attache ask --as <counterparty> '<question>'")
	}

	b, err := openBroker(*policyPath)
	if err != nil {
		return err
	}
	defer b.Close()

	res, err := b.Ask(broker.Request{Counterparty: *as, Question: pos[0], Nonce: *nonce})
	if err != nil {
		return err
	}

	if *out != "" && res.Envelope != nil {
		data, err := json.MarshalIndent(res.Envelope, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
			return err
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(jsonResult(res)); err != nil {
			return err
		}
	} else {
		printResult(res, *out)
	}
	if !res.Answered {
		return refusedError{}
	}
	return nil
}

type askJSON struct {
	Answered  bool           `json:"answered"`
	Answer    *bool          `json:"answer,omitempty"`
	Question  string         `json:"question"`
	Reason    string         `json:"reason,omitempty"`
	Learned   string         `json:"learned,omitempty"`
	Bits      float64        `json:"bits"`
	Remaining uint64         `json:"remaining,omitempty"`
	Floor     uint64         `json:"floor,omitempty"`
	LedgerSeq int64          `json:"ledger_seq"`
	Envelope  *sign.Envelope `json:"envelope,omitempty"`
}

func jsonResult(r broker.Result) askJSON {
	j := askJSON{
		Answered: r.Answered, Question: r.Question, Reason: r.Reason,
		Learned: r.Learned, Bits: round3(r.Bits), Remaining: r.Remaining,
		Floor: r.Floor, LedgerSeq: r.Seq, Envelope: r.Envelope,
	}
	if r.Answered {
		a := r.Answer
		j.Answer = &a
	}
	return j
}

func printResult(r broker.Result, out string) {
	if !r.Answered {
		fmt.Printf("REFUSED  %s\n         %s\n", r.Question, r.Reason)
		return
	}
	verdict := "FALSE"
	if r.Answer {
		verdict = "TRUE "
	}
	fmt.Printf("%s    %s\n", verdict, r.Question)
	fmt.Printf("         learned    %s\n", r.Learned)
	fmt.Printf("         cost       %.2f bits\n", r.Bits)
	fmt.Printf("         remaining  %s possible (floor %s)\n", r.Unit(r.Remaining), r.Unit(r.Floor))
	if out != "" {
		fmt.Printf("         signed  →  %s (ledger seq %d)\n", out, r.Seq)
	} else {
		fmt.Printf("         signed     ledger seq %d (use --out to save the envelope)\n", r.Seq)
	}
}

func round3(f float64) float64 {
	v, _ := strconv.ParseFloat(strconv.FormatFloat(f, 'f', 3, 64), 64)
	return v
}

// ---- budget -----------------------------------------------------------------

func cmdBudget(args []string) error {
	fl := flag.NewFlagSet("budget", flag.ContinueOnError)
	policyPath := fl.String("policy", defaultPolicy, "policy file")
	as := fl.String("as", "", "counterparty (required for per_counterparty scope)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	b, err := openBroker(*policyPath)
	if err != nil {
		return err
	}
	defer b.Close()

	lines, err := b.Budget(*as)
	if err != nil {
		return err
	}
	scope := "global (all counterparties pooled)"
	if b.Policy().Scope == policy.ScopePerCounterparty {
		scope = "counterparty " + *as
	}
	fmt.Printf("scope: %s\n\n", scope)

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ATTRIBUTE\tFLOOR\tSTILL POSSIBLE\tHEADROOM\tDISCLOSED\tKNOWN")
	for _, l := range lines {
		known := "nothing"
		if l.Disclosed {
			known = l.Known
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%.2f bits\t%s\n",
			l.Attr, l.Unit(l.Floor), l.Unit(l.Remaining), l.Unit(l.Headroom), l.Bits, known)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, l := range lines {
		if l.Warning != "" {
			fmt.Printf("\nwarning: %s: %s\n", l.Attr, l.Warning)
		}
	}
	return nil
}

// ---- log --------------------------------------------------------------------

func cmdLog(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: attache log tail|show")
	}
	sub, args := args[0], args[1:]
	fl := flag.NewFlagSet("log "+sub, flag.ContinueOnError)
	policyPath := fl.String("policy", defaultPolicy, "policy file")
	n := fl.Int("n", 20, "number of records")
	flags, pos := splitFlags(args, nil)
	if err := fl.Parse(flags); err != nil {
		return err
	}
	pol, err := loadPolicy(*policyPath)
	if err != nil {
		return err
	}
	recs, err := ledger.Read(pol.LedgerPath)
	if err != nil {
		return err
	}

	switch sub {
	case "tail":
		if len(recs) > *n {
			recs = recs[len(recs)-*n:]
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SEQ\tTIME\tCOUNTERPARTY\tOUTCOME\tQUESTION\tDETAIL")
		for _, r := range recs {
			ev := r.Event
			outcome, detail := "refused", ev.Reason
			if ev.Kind == ledger.KindAnswer && ev.Answer != nil {
				outcome = strconv.FormatBool(*ev.Answer)
				detail = fmt.Sprintf("%.2f bits", float64(ev.BitsMilli)/1000)
			}
			ts := r.TS
			if t, err := time.Parse(time.RFC3339Nano, r.TS); err == nil {
				ts = t.Format("2006-01-02T15:04:05")
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n", r.Seq, ts, ev.Counterparty, outcome, ev.Question, detail)
		}
		return tw.Flush()
	case "show":
		if len(pos) != 1 {
			return errors.New("usage: attache log show <seq>")
		}
		seq, err := strconv.ParseInt(pos[0], 10, 64)
		if err != nil {
			return fmt.Errorf("seq: %w", err)
		}
		for _, r := range recs {
			if r.Seq == seq {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(r)
			}
		}
		return fmt.Errorf("no record with seq %d", seq)
	}
	return fmt.Errorf("unknown log command %q", sub)
}

// ---- verify -----------------------------------------------------------------

func cmdVerify(args []string) error {
	fl := flag.NewFlagSet("verify", flag.ContinueOnError)
	policyPath := fl.String("policy", defaultPolicy, "policy file")
	if err := fl.Parse(args); err != nil {
		return err
	}
	pol, err := loadPolicy(*policyPath)
	if err != nil {
		return err
	}
	recs, err := ledger.Read(pol.LedgerPath)
	if err != nil {
		return err
	}

	// With the passphrase, use the key and head from the vault: the
	// strongest check. Without it, fall back to the published public key and
	// say what was skipped.
	var head *vault.Head
	var pubStr string
	if pass, perr := passphrase(); perr == nil {
		v, err := vault.Open(pol.VaultPath, pass)
		if err != nil {
			return err
		}
		pubStr = sign.FormatPublicKey(v.PublicKey())
		h := v.C.LedgerHead
		head = &h
	} else {
		b, err := os.ReadFile(pubkeyPath(pol))
		if err != nil {
			return fmt.Errorf("no passphrase and no public key at %s: %w", pubkeyPath(pol), err)
		}
		pubStr = string(b)
	}
	pub, err := sign.ParsePublicKey(pubStr)
	if err != nil {
		return err
	}

	n, verr := ledger.Verify(recs, pub)
	if verr != nil {
		fmt.Printf("LEDGER TAMPERED: %v\n%d record(s) verified before the break\n", verr, n)
		return refusedError{}
	}
	if head != nil {
		switch {
		case head.Seq > int64(len(recs)):
			fmt.Printf("LEDGER TRUNCATED: the vault expects %d record(s), the ledger has %d\n", head.Seq, len(recs))
			return refusedError{}
		case head.Seq > 0 && recs[head.Seq-1].Hash != head.Hash:
			fmt.Printf("LEDGER REPLACED: record %d does not match the head stored in the vault\n", head.Seq)
			return refusedError{}
		}
	}
	fmt.Printf("ledger intact: %d record(s), hash chain unbroken, all signatures valid\n", n)
	if head == nil {
		fmt.Println("note: truncation check skipped — it needs the vault passphrase")
	}
	return nil
}

func cmdVerifyAnswer(args []string) error {
	fl := flag.NewFlagSet("verify-answer", flag.ContinueOnError)
	pubFlag := fl.String("pubkey", "", "issuer public key to pin (ed25519:...)")
	policyPath := fl.String("policy", defaultPolicy, "policy file (to find the local public key)")
	flags, pos := splitFlags(args, nil)
	if err := fl.Parse(flags); err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: attache verify-answer [--pubkey ed25519:...] <answer.json>")
	}

	pubStr := *pubFlag
	if pubStr == "" {
		pol, err := loadPolicy(*policyPath)
		if err != nil {
			return fmt.Errorf("no --pubkey given and no local policy to find one: %w", err)
		}
		b, err := os.ReadFile(pubkeyPath(pol))
		if err != nil {
			return fmt.Errorf("no --pubkey given: %w", err)
		}
		pubStr = string(b)
	}
	pub, err := sign.ParsePublicKey(pubStr)
	if err != nil {
		return err
	}

	data, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	var env sign.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return fmt.Errorf("not an answer envelope: %w", err)
	}
	if err := sign.Verify(env, pub, time.Now()); err != nil {
		fmt.Printf("INVALID: %v\n", err)
		return refusedError{}
	}
	fmt.Printf("VALID    %s → %t\n", env.Question, env.Answer)
	fmt.Printf("         principal %s, for %s\n", env.Principal, env.Counterparty)
	fmt.Printf("         issued %s, expires %s, ledger seq %d\n", env.IssuedAt, env.ExpiresAt, env.LedgerSeq)
	if env.Nonce != "" {
		fmt.Printf("         nonce %s\n", env.Nonce)
	}
	return nil
}

func cmdPubkey(args []string) error {
	fl := flag.NewFlagSet("pubkey", flag.ContinueOnError)
	policyPath := fl.String("policy", defaultPolicy, "policy file")
	if err := fl.Parse(args); err != nil {
		return err
	}
	pol, err := loadPolicy(*policyPath)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(pubkeyPath(pol))
	if err != nil {
		return err
	}
	fmt.Print(string(b))
	return nil
}

// ---- probe ------------------------------------------------------------------

func cmdProbe(args []string) error {
	fl := flag.NewFlagSet("probe", flag.ContinueOnError)
	policyPath := fl.String("policy", defaultPolicy, "policy file")
	attr := fl.String("attr", "", "base attribute to attack (required)")
	value := fl.String("value", "", "synthetic secret (default: random within the domain)")
	noAudit := fl.Bool("no-audit", false, "attack an allowlist-only broker (floor 1) for comparison")
	flags, pos := splitFlags(args, map[string]bool{"no-audit": true})
	if err := fl.Parse(flags); err != nil {
		return err
	}
	if *attr == "" && len(pos) == 1 {
		*attr = pos[0]
	}
	if *attr == "" {
		return errors.New("usage: attache probe --attr <attribute> [--value V] [--no-audit]")
	}
	pol, err := loadPolicy(*policyPath)
	if err != nil {
		return err
	}
	now := time.Now()
	if *value == "" {
		if *value, err = probe.RandomValue(pol, *attr, now); err != nil {
			return err
		}
	}
	rep, err := probe.Run(pol, probe.Options{Attr: *attr, Value: *value, Audit: !*noAudit, Now: now})
	if err != nil {
		return err
	}

	a := rep.Attr
	mode := fmt.Sprintf("on — floor %s", a.FormatSize(rep.Floor))
	if !rep.Audit {
		mode = "off — allowlist only, every question permitted"
	}
	fmt.Printf("adversary  adaptive, allowed every operator on %s\n", a.Name)
	fmt.Printf("secret     %s = %s (synthetic; your vault is not opened)\n", a.Name, rep.Secret)
	fmt.Printf("audit      %s\n\n", mode)

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "#\tQUESTION\tANSWER\tSTILL POSSIBLE")
	for i, s := range rep.Steps {
		ans, left := "REFUSED", s.Reason
		if s.Answered {
			ans, left = strconv.FormatBool(s.Answer), a.FormatSize(s.Remaining)
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", i+1, s.Question, ans, left)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	questions := "questions"
	if rep.Asked() == 1 {
		questions = "question"
	}
	fmt.Printf("\nafter %d %s the attacker knows: %s (%s)\n", rep.Asked(), questions, rep.Known, a.FormatSize(rep.Remaining))
	switch {
	case !rep.Consistent:
		return errors.New("internal error: the attacker's knowledge excludes the secret")
	case rep.Recovered() && rep.Floor > 1:
		fmt.Printf("RECOVERED  the exact value — the policy's floor of %s would have stopped this\n", a.FormatSize(rep.Floor))
	case rep.Held():
		fmt.Printf("FLOOR HELD  %s still possible (floor %s)\n", a.FormatSize(rep.Remaining), a.FormatSize(rep.Floor))
	default:
		fmt.Printf("FLOOR BREACHED  %s left, floor %s\n", a.FormatSize(rep.Remaining), a.FormatSize(rep.Floor))
	}
	return nil
}
