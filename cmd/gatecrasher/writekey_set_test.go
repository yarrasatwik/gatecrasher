package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/yarrasatwik/gatecrasher/internal/app"
	"github.com/yarrasatwik/gatecrasher/internal/config"
	"github.com/yarrasatwik/gatecrasher/internal/writekey"
)

const plainWriteKey = "plainkey.abcdefghijklmnopqrstuvwxyz012345"

// typed returns a secretReader that answers prompts from a script and
// records the prompts it was shown.
func typed(answers ...string) (secretReader, *[]string) {
	var prompts []string
	return func(p string) ([]byte, error) {
		prompts = append(prompts, p)
		if len(answers) == 0 {
			return nil, errors.New("no more input")
		}
		a := answers[0]
		answers = answers[1:]
		return []byte(a), nil
	}, &prompts
}

func storeKey(t *testing.T, stateDir, key, pass string) {
	t.Helper()
	f, err := writekey.Seal(key, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	if err := writekey.Save(stateDir, f); err != nil {
		t.Fatal(err)
	}
}

func TestWriteKeySetStoresAnEncryptedFile(t *testing.T) {
	cfgPath, stateDir := workspace(t)
	g, out := fakeGate(nil, true, true, "")
	ask, prompts := typed(testWriteKey, "a good passphrase", "a good passphrase")
	if err := runWriteKey([]string{"set", "--config", cfgPath}, g, ask, out); err != nil {
		t.Fatal(err)
	}
	if len(*prompts) != 3 {
		t.Fatalf("prompts = %q", *prompts)
	}
	raw, err := os.ReadFile(writekey.Path(stateDir))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(testWriteKey)) || strings.Contains(out.String(), testWriteKey) {
		t.Fatal("the key leaked into the file or the output")
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(writekey.Path(stateDir))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v", fi.Mode().Perm())
		}
	}
	// status never shows the key.
	out.Reset()
	if err := runWriteKey([]string{"status", "--config", cfgPath}, g, ask, out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "present") || strings.Contains(out.String(), testWriteKey) {
		t.Fatalf("status = %q", out.String())
	}
	// remove.
	if err := runWriteKey([]string{"remove", "--config", cfgPath}, g, ask, out); err != nil {
		t.Fatal(err)
	}
	if writekey.Exists(stateDir) {
		t.Fatal("remove left the file")
	}
}

func TestWriteKeySetAndRemoveAreRefusedWithoutAPerson(t *testing.T) {
	cfgPath, stateDir := workspace(t)
	storeKey(t, stateDir, testWriteKey, "a good passphrase")
	for name, g := range map[string]*gate{
		"agent session": mustGate(map[string]string{"CLAUDECODE": "1"}, true, true),
		"CI":            mustGate(map[string]string{"CI": "true"}, true, true),
		"piped stdin":   mustGate(nil, false, true),
		"piped stdout":  mustGate(nil, true, false),
	} {
		for _, sub := range []string{"set", "remove"} {
			ask, prompts := typed(testWriteKey, "a good passphrase", "a good passphrase")
			err := runWriteKey([]string{sub, "--config", cfgPath}, g, ask, &bytes.Buffer{})
			var ge *gateError
			if !errors.As(err, &ge) {
				t.Errorf("%s %s: err = %v, want a gate refusal", name, sub, err)
			}
			if len(*prompts) != 0 {
				t.Errorf("%s %s: prompted for input before refusing", name, sub)
			}
		}
	}
	if !writekey.Exists(stateDir) {
		t.Fatal("a refused remove deleted the file")
	}
	// status is read-only and allowed anywhere.
	if err := runWriteKey([]string{"status", "--config", cfgPath}, mustGate(map[string]string{"CI": "1"}, false, false), nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
}

func TestWriteKeySetValidatesPassphrase(t *testing.T) {
	cfgPath, stateDir := workspace(t)
	g, out := fakeGate(nil, true, true, "")
	for name, answers := range map[string][]string{
		"mismatch": {testWriteKey, "a good passphrase", "another one entirely"},
		"short":    {testWriteKey, "short", "short"},
		"no key":   {""},
	} {
		ask, _ := typed(answers...)
		if err := runWriteKey([]string{"set", "--config", cfgPath}, g, ask, out); err == nil {
			t.Errorf("%s: expected an error", name)
		} else if strings.Contains(err.Error(), testWriteKey) {
			t.Errorf("%s: error contains the key", name)
		}
		if writekey.Exists(stateDir) {
			t.Fatalf("%s: stored anyway", name)
		}
	}
}

func TestLoaderPrefersEncryptedKeyAndIgnoresPlainOne(t *testing.T) {
	cfgPath, stateDir := workspace(t)
	storeKey(t, stateDir, testWriteKey, "a good passphrase")
	t.Setenv("GATECRASHER_WRITE_API_KEY", plainWriteKey)
	cfg, err := config.LoadForWrites(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	g, _ := fakeGate(nil, true, true, "")
	ask, prompts := typed("a good passphrase")
	var w bytes.Buffer
	resolveWriteKey(cfg, g, ask, &w)
	if cfg.WriteAPIKey != testWriteKey || cfg.WritesDisabled {
		t.Fatalf("the decrypted key was not used (disabled=%v)", cfg.WritesDisabled)
	}
	if len(*prompts) != 1 || *prompts == nil || !strings.Contains((*prompts)[0], "Passphrase for the encrypted write key") {
		t.Fatalf("prompts = %q", *prompts)
	}
	if !strings.Contains(w.String(), "ignoring the plain-text one") {
		t.Fatalf("no warning about the plain-text key: %q", w.String())
	}
	if strings.Contains(w.String(), testWriteKey) || strings.Contains(w.String(), plainWriteKey) {
		t.Fatal("a key leaked into the output")
	}
}

func TestLoaderWithoutEncryptedKeyKeepsToday(t *testing.T) {
	cfgPath, _ := workspace(t)
	t.Setenv("GATECRASHER_WRITE_API_KEY", plainWriteKey)
	cfg, err := config.LoadForWrites(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	g, _ := fakeGate(nil, true, true, "")
	ask, prompts := typed()
	var w bytes.Buffer
	resolveWriteKey(cfg, g, ask, &w)
	if cfg.WriteAPIKey != plainWriteKey || cfg.WritesDisabled || len(*prompts) != 0 || w.Len() != 0 {
		t.Fatalf("no encrypted key must change nothing: key %q disabled %v prompts %d out %q", cfg.WriteAPIKey, cfg.WritesDisabled, len(*prompts), w.String())
	}
}

func TestLoaderDisablesWritesWithoutThePassphrase(t *testing.T) {
	cfgPath, stateDir := workspace(t)
	storeKey(t, stateDir, testWriteKey, "a good passphrase")
	t.Setenv("GATECRASHER_WRITE_API_KEY", plainWriteKey)
	t.Setenv("GATECRASHER_ORG_API_KEY", "orgkey01.abcdefghijklmnopqrstuvwxyz012345")
	for name, tc := range map[string]struct {
		g       *gate
		answers []string
		want    string
	}{
		"enter to skip":    {mustGate(nil, true, true), []string{""}, "skipped"},
		"wrong 3 times":    {mustGate(nil, true, true), []string{"nope nope", "nope nope", "nope nope"}, "wrong 3 times"},
		"no terminal":      {mustGate(nil, false, true), nil, "real terminal"},
		"agent session":    {mustGate(map[string]string{"CLAUDECODE": "1"}, true, true), nil, "real terminal"},
		"prompt read fail": {mustGate(nil, true, true), nil, "could not read the passphrase"},
	} {
		cfg, err := config.LoadForWrites(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		ask, _ := typed(tc.answers...)
		var w bytes.Buffer
		resolveWriteKey(cfg, tc.g, ask, &w)
		if !cfg.WritesDisabled || cfg.WriteAPIKey != "" {
			t.Errorf("%s: writes must be disabled with no key (disabled=%v key=%q)", name, cfg.WritesDisabled, cfg.WriteAPIKey)
		}
		if !strings.Contains(w.String(), "writes are disabled") || !strings.Contains(w.String(), tc.want) {
			t.Errorf("%s: message = %q", name, w.String())
		}
		// Even a wrong passphrase is explained.
		if name == "wrong 3 times" && !strings.Contains(w.String(), "passphrase is wrong") {
			t.Errorf("%s: no clear wrong-passphrase error: %q", name, w.String())
		}
	}
}

// With writes disabled the app must not fall back to the org key.
func TestDisabledWritesRefuseToApply(t *testing.T) {
	cfgPath, stateDir := workspace(t)
	storeKey(t, stateDir, testWriteKey, "a good passphrase")
	old := readSecret
	t.Cleanup(func() { readSecret = old })
	readSecret, _ = typed("")
	a, err := loadWithWriteKey(&common{config: cfgPath}, mustGate(nil, true, true))
	if err != nil {
		t.Fatal(err)
	}
	if !a.Cfg.WritesDisabled || a.KeysSplit() {
		t.Fatal("expected disabled writes")
	}
	if note := keySplitNote(a); note != "" {
		t.Fatalf("no keys-not-split note while writes are disabled: %q", note)
	}
	if _, err := a.Applier(t.Context()); !errors.Is(err, app.ErrWritesDisabled) {
		t.Fatalf("Applier err = %v", err)
	}
	// Interactive write commands refuse outright.
	if _, err := loadWriter(&common{config: cfgPath}, mustGate(nil, true, true)); !errors.Is(err, errWritesLocked) {
		t.Fatalf("loadWriter err = %v", err)
	}
}

func TestLoadWriterUnlocksForAPerson(t *testing.T) {
	cfgPath, stateDir := workspace(t)
	storeKey(t, stateDir, testWriteKey, "a good passphrase")
	t.Setenv("GATECRASHER_WRITE_API_KEY", plainWriteKey)
	old := readSecret
	t.Cleanup(func() { readSecret = old })
	readSecret, _ = typed("a good passphrase")
	a, err := loadWriter(&common{config: cfgPath}, mustGate(nil, true, true))
	if err != nil {
		t.Fatal(err)
	}
	if a.Cfg.WriteAPIKey != testWriteKey || !a.KeysSplit() {
		t.Fatal("the encrypted key was not loaded")
	}
	// An agent session never gets any write key and is never prompted.
	readSecret, _ = typed()
	a, err = loadWriter(&common{config: cfgPath}, mustGate(map[string]string{"CLAUDECODE": "1"}, true, true))
	if err != nil || a.Cfg.WriteAPIKey != "" {
		t.Fatalf("agent session: key %q err %v", a.Cfg.WriteAPIKey, err)
	}
}

func TestPlainKeyNote(t *testing.T) {
	cfgPath, stateDir := workspace(t)
	envFile := filepath.Join(filepath.Dir(cfgPath), ".env")
	if err := os.WriteFile(envFile, []byte("GATECRASHER_WRITE_API_KEY="+plainWriteKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Unsetenv("GATECRASHER_WRITE_API_KEY") })
	os.Unsetenv("GATECRASHER_WRITE_API_KEY")
	cfg, err := config.LoadForWrites(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "GATECRASHER_WRITE_API_KEY is stored in plain text; run `gatecrasher writekey set` and remove it from .env"
	if note := plainKeyNote(cfg); !strings.Contains(note, want) || strings.Contains(note, plainWriteKey) {
		t.Fatalf("note = %q", note)
	}
	storeKey(t, stateDir, testWriteKey, "a good passphrase")
	if note := plainKeyNote(cfg); note != "" {
		t.Fatalf("with an encrypted key the loader warns instead; note = %q", note)
	}
}
