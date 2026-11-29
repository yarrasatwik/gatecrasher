package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yarrasatwik/gatecrasher/internal/audit"
	"github.com/yarrasatwik/gatecrasher/internal/config"
	"github.com/yarrasatwik/gatecrasher/internal/model"
	"github.com/yarrasatwik/gatecrasher/internal/passkey"
	"github.com/yarrasatwik/gatecrasher/internal/writekey"
)

// recordRequirement appends the entry the web UI writes before storing the
// first passkey.
func recordRequirement(t *testing.T, stateDir string) *audit.Log {
	t.Helper()
	l, err := audit.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append("tester", audit.ActionPasskeyRequired, "", map[string]any{"passkey": "Laptop"}); err != nil {
		t.Fatal(err)
	}
	return l
}

func typedProd(t *testing.T, state string) *gate {
	t.Helper()
	g, _ := testGate(nil, true, true, "Production\n"+last4(t, state, prodPlan)+"\n")
	return g
}

func TestApproveRefusesProductionWhenThePasskeyFileWasDeleted(t *testing.T) {
	cfg, state := workspace(t)
	recordRequirement(t, state)
	// No passkeys.json: it was deleted after the passkey was registered.
	err := approve(context.Background(), []string{prodPlan, "-config", cfg}, typedProd(t, state))
	if err == nil || !strings.Contains(err.Error(), "Passkeys are required for protected environments (registered on ") ||
		!strings.Contains(err.Error(), "passkey store") {
		t.Fatalf("err = %v, want the missing passkey store refusal", err)
	}
	if rec := planState(t, state, prodPlan); rec.State != model.PlanPending {
		t.Fatalf("plan is %s, want pending", rec.State)
	}
	// Development is unaffected.
	g, _ := testGate(nil, true, true, "")
	if err := approve(context.Background(), []string{devPlan, "--confirm", "Development", "-config", cfg}, g); err != nil {
		t.Fatalf("development approval: %v", err)
	}
}

func TestServeReadsTheRecordedRequirement(t *testing.T) {
	cfg, state := workspace(t)
	a, err := load(&common{config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := startPasskeys(a, "127.0.0.1:8787")
	if err != nil {
		t.Fatal(err)
	}
	if need, err := m.Gate(); need || err != nil {
		t.Fatalf("Gate with nothing recorded = %v, %v", need, err)
	}
	recordRequirement(t, state)
	var missing *passkey.MissingError
	if need, err := m.Gate(); !need || !errors.As(err, &missing) {
		t.Fatalf("Gate with the requirement recorded = %v, %v", need, err)
	}
}

func TestApproveRefusesProductionWithACorruptPasskeyFile(t *testing.T) {
	cfg, state := workspace(t)
	if err := os.WriteFile(filepath.Join(state, passkey.FileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := approve(context.Background(), []string{prodPlan, "-config", cfg}, typedProd(t, state))
	if err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("err = %v, want the corrupt passkey store refusal", err)
	}
}

func TestApproveRefusesProductionWithATruncatedAuditLog(t *testing.T) {
	cfg, state := workspace(t)
	l := recordRequirement(t, state)
	raw, err := os.ReadFile(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	// Cut the log in the middle of its last line.
	if err := os.WriteFile(l.Path(), raw[:len(raw)-20], 0o600); err != nil {
		t.Fatal(err)
	}
	err = approve(context.Background(), []string{prodPlan, "-config", cfg}, typedProd(t, state))
	if err == nil || !strings.Contains(err.Error(), "audit log does not verify") {
		t.Fatalf("err = %v, want the audit log refusal", err)
	}
}

func TestApproveAfterTheRequirementWasRemoved(t *testing.T) {
	cfg, state := workspace(t)
	l := recordRequirement(t, state)
	if _, err := l.Append("tester", audit.ActionPasskeyRequirementRemoved, "", nil); err != nil {
		t.Fatal(err)
	}
	if err := approve(context.Background(), []string{prodPlan, "-config", cfg}, typedProd(t, state)); err != nil {
		t.Fatalf("typed approval after the requirement was removed: %v", err)
	}
	if rec := planState(t, state, prodPlan); rec.State != model.PlanApproved {
		t.Fatalf("plan is %s, want approved", rec.State)
	}
}

func TestWriteKeyRecordsThePasskeyRequirement(t *testing.T) {
	dir := t.TempDir()
	const key = "test-write-key-value"
	pass := "correct horse battery"
	f, err := writekey.Seal(key, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	if err := writekey.Save(dir, f); err != nil {
		t.Fatal(err)
	}
	l := recordRequirement(t, dir)
	unlock := func() *config.Config {
		cfg := &config.Config{StateDir: dir}
		g, _ := testGate(nil, true, true, "")
		resolveWriteKey(cfg, g, func(string) ([]byte, error) { return []byte(pass), nil }, &bytes.Buffer{})
		return cfg
	}

	// Unlocking records the requirement in the encrypted file.
	if cfg := unlock(); cfg.WritesDisabled || cfg.WriteAPIKey != key {
		t.Fatalf("unlock failed: disabled=%v", cfg.WritesDisabled)
	}
	if _, ok := writekey.PasskeysRequiredSince(dir); !ok {
		t.Fatal("the write key does not record the passkey requirement")
	}

	// It holds when the audit log no longer has the record.
	if err := os.Remove(l.Path()); err != nil {
		t.Fatal(err)
	}
	if _, err := passkey.Check(dir, l); err == nil || !strings.Contains(err.Error(), "Passkeys are required") {
		t.Fatalf("Check with the record only in the write key = %v", err)
	}

	// Removing the record from the file makes the key impossible to unlock.
	stored, err := writekey.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	stored.PasskeysRequiredSince = ""
	if err := writekey.Save(dir, stored); err != nil {
		t.Fatal(err)
	}
	if cfg := unlock(); !cfg.WritesDisabled || cfg.WriteAPIKey != "" {
		t.Fatal("a write key with its passkey record removed was unlocked")
	}
}

func TestWriteKeyRecordClearedAfterTheLastPasskeyWasRemoved(t *testing.T) {
	dir := t.TempDir()
	const key = "test-write-key-value"
	pass := "correct horse battery"
	f, err := writekey.SealRecording(key, []byte(pass), "2026-01-02T03:04:05Z")
	if err != nil {
		t.Fatal(err)
	}
	if err := writekey.Save(dir, f); err != nil {
		t.Fatal(err)
	}
	l := recordRequirement(t, dir)
	if _, err := l.Append("tester", audit.ActionPasskeyRequirementRemoved, "", nil); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{StateDir: dir}
	g, _ := testGate(nil, true, true, "")
	resolveWriteKey(cfg, g, func(string) ([]byte, error) { return []byte(pass), nil }, &bytes.Buffer{})
	if cfg.WriteAPIKey != key {
		t.Fatal("unlock failed")
	}
	if _, ok := writekey.PasskeysRequiredSince(dir); ok {
		t.Fatal("the record was kept after the requirement was removed")
	}
	if n, err := passkey.Check(dir, l); n != 0 || err != nil {
		t.Fatalf("Check = %d, %v", n, err)
	}
}
