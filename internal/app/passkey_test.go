package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yarrasatwik/gatecrasher/internal/audit"
	"github.com/yarrasatwik/gatecrasher/internal/fixes"
	"github.com/yarrasatwik/gatecrasher/internal/model"
	"github.com/yarrasatwik/gatecrasher/internal/passkey"
)

func prodRecord(t *testing.T, a *App, id string) {
	t.Helper()
	p := model.Plan{ID: id, CreatedAt: time.Unix(1700000000, 0).UTC(), Environment: "Production", Production: true,
		Title: "Disable client traits", TargetObject: "environment:Production",
		Operations: []model.Operation{{Kind: "env.patch", Automatic: true, Method: "PATCH", Path: "environments/KEY/",
			Body: map[string]any{"allow_client_traits": false}}}}
	p.Hash = p.ComputeHash()
	if err := a.Store.Save(&model.PlanRecord{Plan: p, State: model.PlanPending}); err != nil {
		t.Fatal(err)
	}
}

func TestProductionApprovalRefusedWhenTheRequirementOutlivesThePasskeyFile(t *testing.T) {
	a := newTestApp(t, newTestFlagsmith(t), nil)
	prodRecord(t, a, "plan-aaaa0003")
	if _, err := a.Log.Append("tester", audit.ActionPasskeyRequired, "", nil); err != nil {
		t.Fatal(err)
	}
	var missing *passkey.MissingError
	for _, ch := range []string{fixes.ChannelTTY, fixes.ChannelWeb, fixes.ChannelCLI} {
		if _, err := a.Approve("plan-aaaa0003", "alice", ch, "Production", ""); !errors.As(err, &missing) {
			t.Fatalf("channel %s: err = %v, want the missing passkey store refusal", ch, err)
		}
	}
	if err := os.WriteFile(filepath.Join(a.Cfg.StateDir, passkey.FileName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Approve("plan-aaaa0003", "alice", fixes.ChannelWeb, "Production", ""); err == nil {
		t.Fatal("approved with a corrupt passkey store")
	}
}

func TestProductionApprovalNeedsThePasskeyChannelOnceRegistered(t *testing.T) {
	a := newTestApp(t, newTestFlagsmith(t), nil)
	prodRecord(t, a, "plan-aaaa0001")
	prodRecord(t, a, "plan-aaaa0002")

	// No passkey: the typed flow is unchanged.
	if _, err := a.Approve("plan-aaaa0001", "alice", fixes.ChannelWeb, "Production", ""); err != nil {
		t.Fatalf("approval with no passkeys: %v", err)
	}

	raw := `{"user_id":"AAAA","passkeys":[{"label":"Laptop","created_at":"2026-01-02T03:04:05Z","credential":{"id":"AQIDBAUGBwg=","publicKey":"AAAA"}}]}`
	if err := os.WriteFile(filepath.Join(a.Cfg.StateDir, passkey.FileName), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, ch := range []string{fixes.ChannelTTY, fixes.ChannelWeb, fixes.ChannelCLI} {
		if _, err := a.Approve("plan-aaaa0002", "alice", ch, "Production", ""); !errors.Is(err, ErrPasskeyRequired) {
			t.Fatalf("channel %s: err = %v, want ErrPasskeyRequired", ch, err)
		}
	}
	rec, err := a.ApproveWithPasskey("plan-aaaa0002", "alice", "Production", "", "Laptop", "AQIDBAUG")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Approval.Channel != fixes.ChannelWebPasskey || rec.Approval.Passkey != "Laptop" || rec.Approval.PasskeyID != "AQIDBAUG" {
		t.Fatalf("approval = %+v", rec.Approval)
	}
	es, _ := a.Log.Entries()
	var found bool
	for _, e := range es {
		if e.Action == audit.ActionApprove && e.PlanID == "plan-aaaa0002" {
			var d map[string]any
			_ = e.Decode(&d)
			found = d["channel"] == "web+passkey" && d["passkey"] == "Laptop" && d["passkey_id"] == "AQIDBAUG"
		}
	}
	if !found {
		t.Fatalf("audit log lacks the web+passkey approval: %v", es)
	}
}
