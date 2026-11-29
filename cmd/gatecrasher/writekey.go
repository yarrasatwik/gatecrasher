package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/yarrasatwik/gatecrasher/internal/audit"
	"github.com/yarrasatwik/gatecrasher/internal/config"
	"github.com/yarrasatwik/gatecrasher/internal/passkey"
	"github.com/yarrasatwik/gatecrasher/internal/redact"
	"github.com/yarrasatwik/gatecrasher/internal/writekey"
)

const (
	minPassphrase = 8
	maxAttempts   = 3

	unlockPrompt = "Passphrase for the encrypted write key (press Enter to skip; writes stay disabled): "
)

// readSecret reads one line from the terminal without echo. Tests replace it.
var readSecret = systemReadSecret

type secretReader func(prompt string) ([]byte, error)

func systemReadSecret(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return b, err
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// humanOnly refuses an action that only a person at a real terminal may do:
// not an agent or CI session, and stdin and stdout must be terminals.
func (g *gate) humanOnly(what string) error {
	prefix := "refusing to " + what + ": "
	if k := g.agentSession(); k != "" {
		return &gateError{prefix + "this is a coding-agent or CI session (" + k + " is set). Run this command yourself in a real terminal."}
	}
	if !g.stdinTTY() || !g.stdoutTTY() {
		return &gateError{prefix + "stdin and stdout must both be a terminal, because the key and passphrase are typed by a person. Run this command yourself in a real terminal."}
	}
	return nil
}

func cmdWriteKey(ctx context.Context, args []string) error {
	return runWriteKey(args, newGate(), readSecret, os.Stdout)
}

func runWriteKey(args []string, g *gate, ask secretReader, out io.Writer) error {
	fs, c := newFlags("writekey")
	sub := ""
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		sub, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch sub {
	case "set", "status", "remove":
	default:
		return errors.New("usage: gatecrasher writekey set | status | remove")
	}
	cfg, err := loadConfigOnly(c)
	if err != nil {
		return err
	}
	dir := cfg.StateDir
	switch sub {
	case "status":
		return writeKeyStatus(dir, out)
	case "remove":
		if err := g.humanOnly("remove the encrypted write key"); err != nil {
			return err
		}
		if !writekey.Exists(dir) {
			fmt.Fprintln(out, "no encrypted write key to remove")
			return nil
		}
		if err := writekey.Remove(dir); err != nil {
			return fmt.Errorf("remove %s: %w", writekey.Path(dir), err)
		}
		fmt.Fprintln(out, "removed "+writekey.Path(dir)+"; writes fall back to GATECRASHER_WRITE_API_KEY or the org key")
		return nil
	}
	return writeKeySet(dir, g, ask, out)
}

func writeKeyStatus(dir string, out io.Writer) error {
	if !writekey.Exists(dir) {
		fmt.Fprintln(out, "encrypted write key: not set (writes use GATECRASHER_WRITE_API_KEY from the environment, or the org key)")
		return nil
	}
	p := writekey.Path(dir)
	f, err := writekey.Load(dir)
	if err != nil {
		fmt.Fprintf(out, "encrypted write key: present at %s but unreadable: %s\n", p, safe(err.Error()))
		return nil
	}
	fmt.Fprintf(out, "encrypted write key: present at %s (version %d, %s N=%d r=%d p=%d, AES-256-GCM)\n",
		p, f.Version, f.KDF.Name, f.KDF.N, f.KDF.R, f.KDF.P)
	return nil
}

func writeKeySet(dir string, g *gate, ask secretReader, out io.Writer) error {
	if err := g.humanOnly("store a write key"); err != nil {
		return err
	}
	if writekey.Exists(dir) {
		return fmt.Errorf("an encrypted write key already exists at %s; run `gatecrasher writekey remove` first to replace it", writekey.Path(dir))
	}
	key, err := ask("Write API key (input hidden): ")
	if err != nil {
		return errors.New("could not read the write key from the terminal")
	}
	defer zeroBytes(key)
	if len(key) == 0 {
		return errors.New("no write key entered; nothing stored")
	}
	pass, err := ask("New passphrase (input hidden): ")
	if err != nil {
		return errors.New("could not read the passphrase from the terminal")
	}
	defer zeroBytes(pass)
	if len(pass) < minPassphrase {
		return fmt.Errorf("the passphrase must be at least %d characters; nothing stored", minPassphrase)
	}
	again, err := ask("Repeat passphrase: ")
	if err != nil {
		return errors.New("could not read the passphrase from the terminal")
	}
	defer zeroBytes(again)
	if string(again) != string(pass) {
		return errors.New("the two passphrases do not match; nothing stored")
	}
	f, err := writekey.Seal(string(key), pass)
	if err != nil {
		return fmt.Errorf("encrypt the write key: %s", safe(err.Error()))
	}
	if err := writekey.Save(dir, f); err != nil {
		return fmt.Errorf("write %s: %w", writekey.Path(dir), err)
	}
	fmt.Fprintf(out, "encrypted write key stored at %s\n", writekey.Path(dir))
	fmt.Fprintln(out, "now remove GATECRASHER_WRITE_API_KEY from .env and your environment; `gatecrasher serve` will ask for the passphrase")
	return nil
}

// resolveWriteKey applies the encrypted write key to a config loaded with
// config.LoadForWrites. With no encrypted key it changes nothing (the plain
// key from the environment or .env, or the org key, stays as before). With
// one, a plain-text key is ignored with a warning and the passphrase is asked
// for; if it is not supplied (Enter, no terminal, or three wrong tries)
// WritesDisabled is set so nothing is written with any other key.
func resolveWriteKey(cfg *config.Config, g *gate, ask secretReader, w io.Writer) {
	dir := cfg.StateDir
	if !writekey.Exists(dir) {
		return
	}
	if cfg.WriteAPIKey != "" || cfg.WriteKeyInDotEnv {
		fmt.Fprintln(w, yellow("warning: ")+"GATECRASHER_WRITE_API_KEY is set in the environment or .env, but an encrypted write key exists ("+writekey.Path(dir)+"); ignoring the plain-text one. Remove it from .env.")
	}
	cfg.WriteAPIKey = ""
	disable := func(why string) {
		cfg.WritesDisabled = true
		fmt.Fprintln(w, yellow("warning: ")+"writes are disabled: "+why+". Audits and plans still work; applies and rollbacks are refused.")
	}
	f, err := writekey.Load(dir)
	if err != nil {
		disable("the encrypted write key cannot be read (" + safe(err.Error()) + ")")
		return
	}
	if g.channel() != "tty" {
		disable("the encrypted write key needs its passphrase typed in a real terminal")
		return
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		pass, err := ask(unlockPrompt)
		if err != nil {
			disable("could not read the passphrase")
			return
		}
		if len(pass) == 0 {
			disable("the passphrase was skipped")
			return
		}
		key, err := writekey.Open(f, pass)
		if err == nil {
			syncPasskeyRecord(dir, f, key, pass, w)
		}
		zeroBytes(pass)
		if err == nil {
			cfg.WriteAPIKey = key
			redact.Register(key, "KEY")
			fmt.Fprintln(w, green("writekey")+"  unlocked (in memory only)")
			return
		}
		fmt.Fprintln(w, red("error: ")+safe(err.Error()))
	}
	disable("the passphrase was wrong " + fmt.Sprint(maxAttempts) + " times")
}

// syncPasskeyRecord keeps the passkey requirement recorded in the
// encrypted write key in step with the audit log, while the passphrase is
// at hand: once a passkey has been registered the file records it (bound
// into the AES-GCM additional data, so removing the record makes the key
// impossible to unlock), and once the last passkey was removed through the
// web UI the record is cleared. A log that does not verify changes nothing.
func syncPasskeyRecord(dir string, f *writekey.File, key string, pass []byte, w io.Writer) {
	l, err := audit.Open(dir)
	if err != nil {
		return
	}
	r, err := passkey.RequirementFromLog(l)
	if err != nil {
		return
	}
	var since, note string
	switch {
	case r.Required && f.PasskeysRequiredSince == "":
		t := r.Since
		if t.IsZero() {
			t = time.Now()
		}
		since = t.UTC().Format(time.RFC3339)
		note = "now also records that Production changes need a passkey"
	case r.Removed && f.PasskeysRequiredSince != "":
		note = "no longer records a passkey requirement (the last passkey was removed in the web UI)"
	default:
		return
	}
	nf, err := writekey.SealRecording(key, pass, since)
	if err == nil {
		err = writekey.Save(dir, nf)
	}
	if err != nil {
		fmt.Fprintln(w, yellow("warning: ")+"could not update the encrypted write key's passkey record: "+safe(err.Error()))
		return
	}
	fmt.Fprintln(w, green("writekey")+"  "+note)
}

// plainKeyNote is the one-line note `serve` prints when the write key sits in
// plain text in .env. It is empty when an encrypted key exists (resolveWriteKey
// warns then) or .env has no write key.
func plainKeyNote(cfg *config.Config) string {
	if !cfg.WriteKeyInDotEnv || writekey.Exists(cfg.StateDir) {
		return ""
	}
	return yellow("note") + "      GATECRASHER_WRITE_API_KEY is stored in plain text; run `gatecrasher writekey set` and remove it from .env"
}

// errWritesLocked is returned to interactive write commands when the
// encrypted write key was not unlocked.
var errWritesLocked = errors.New("the write key is encrypted and was not unlocked, so nothing can be written; run the command again and enter the passphrase")
