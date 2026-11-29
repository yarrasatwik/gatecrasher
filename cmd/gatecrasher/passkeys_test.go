package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yarrasatwik/gatecrasher/internal/model"
	"github.com/yarrasatwik/gatecrasher/internal/passkey"
)

// writePasskeyFile registers a passkey the way the web UI would have, as far
// as the terminal can tell: an entry in passkeys.json in the state dir.
func writePasskeyFile(t *testing.T, stateDir string) {
	t.Helper()
	raw := `{"user_id":"AAAA","passkeys":[{"label":"Laptop","created_at":"2026-01-02T03:04:05Z","credential":{"id":"AQIDBAUGBwg=","publicKey":"AAAA"}}]}`
	if err := os.WriteFile(filepath.Join(stateDir, passkey.FileName), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestApproveRefusesProductionWhenAPasskeyIsRegistered(t *testing.T) {
	cfg, state := workspace(t)
	writePasskeyFile(t, state)
	// A real terminal, typing exactly what the old flow asked for.
	g, _ := testGate(nil, true, true, "Production\n"+last4(t, state, prodPlan)+"\n")
	err := approve(context.Background(), []string{prodPlan, "-config", cfg}, g)
	if err == nil || !strings.Contains(err.Error(), "Production changes need a passkey: approve, apply and roll back in the web UI (gatecrasher serve)") {
		t.Fatalf("err = %v, want the passkey refusal", err)
	}
	if rec := planState(t, state, prodPlan); rec.State != model.PlanPending || rec.Approval != nil {
		t.Fatalf("plan is %s, want pending", rec.State)
	}

	// Non-protected environments are unaffected.
	g, _ = testGate(nil, true, true, "")
	if err := approve(context.Background(), []string{devPlan, "--confirm", "Development", "-config", cfg}, g); err != nil {
		t.Fatalf("development approval: %v", err)
	}
}

func TestPasskeysList(t *testing.T) {
	cfg, state := workspace(t)
	if err := cmdPasskeys(context.Background(), []string{"list", "-config", cfg}); err != nil {
		t.Fatalf("list with none: %v", err)
	}
	writePasskeyFile(t, state)
	if err := cmdPasskeys(context.Background(), []string{"list", "-config", cfg}); err != nil {
		t.Fatalf("list: %v", err)
	}
	if n := passkey.Count(state); n != 1 {
		t.Fatalf("Count = %d, want 1", n)
	}
	list, err := passkey.List(state)
	if err != nil || len(list) != 1 || list[0].Label != "Laptop" || list[0].IDPrefix != "AQIDBAUG" {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if err := cmdPasskeys(context.Background(), []string{"register"}); err == nil {
		t.Fatal("the CLI must not register passkeys")
	}
	if err := cmdPasskeys(context.Background(), nil); err == nil {
		t.Fatal("usage error expected")
	}
}

func TestUnreadablePasskeyFileStillBlocksTypedApproval(t *testing.T) {
	_, state := workspace(t)
	if err := os.WriteFile(filepath.Join(state, passkey.FileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := passkey.Count(state); n != 1 {
		t.Fatalf("Count of a corrupt file = %d, want 1 (fail closed)", n)
	}
}
