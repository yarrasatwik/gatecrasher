package main

import (
	"context"
	"strings"
	"testing"

	"github.com/yarrasatwik/gatecrasher/internal/audit"
	"github.com/yarrasatwik/gatecrasher/internal/fixes"
	"github.com/yarrasatwik/gatecrasher/internal/model"
)

// withTerminal makes newGate return a person at a real terminal typing input.
func withTerminal(t *testing.T, input string) {
	t.Helper()
	old := newGate
	newGate = func() *gate {
		g, _ := testGate(nil, true, true, input)
		return g
	}
	t.Cleanup(func() { newGate = old })
}

// approvePlan marks a plan approved, as the web UI would have.
func approvePlan(t *testing.T, state, id, env string) {
	t.Helper()
	st, err := fixes.NewStore(state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Approve(id, "tester", fixes.ChannelWeb, env, "", 0); err != nil {
		t.Fatal(err)
	}
}

const wantPasskeyMsg = "Production changes need a passkey: approve, apply and roll back in the web UI (gatecrasher serve)"

func lastRefusal(t *testing.T, state string) map[string]any {
	t.Helper()
	l, err := audit.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	es, err := l.Entries()
	if err != nil {
		t.Fatal(err)
	}
	for i := len(es) - 1; i >= 0; i-- {
		if es[i].Action == audit.ActionRefuse {
			var d map[string]any
			_ = es[i].Decode(&d)
			return d
		}
	}
	return nil
}

func TestTerminalApplyRefusedForProductionOncePasskeysExist(t *testing.T) {
	cfg, state := workspace(t)
	approvePlan(t, state, prodPlan, "Production")
	writePasskeyFile(t, state)
	withTerminal(t, "")
	err := cmdApply(context.Background(), []string{prodPlan, "-config", cfg})
	if err == nil || !strings.Contains(err.Error(), "refusing to apply") || !strings.Contains(err.Error(), wantPasskeyMsg) {
		t.Fatalf("err = %v, want the passkey refusal", err)
	}
	if rec := planState(t, state, prodPlan); rec.State != model.PlanApproved {
		t.Fatalf("plan is %s, want approved (untouched)", rec.State)
	}
	if d := lastRefusal(t, state); d == nil || d["stage"] != "apply" {
		t.Fatalf("refusal not audited: %v", d)
	}
}

func TestTerminalRollbackRefusedForProductionOncePasskeysExist(t *testing.T) {
	cfg, state := workspace(t)
	writePasskeyFile(t, state)
	withTerminal(t, "")
	err := cmdRollback(context.Background(), []string{prodPlan, "-config", cfg})
	if err == nil || !strings.Contains(err.Error(), "refusing to roll back") || !strings.Contains(err.Error(), wantPasskeyMsg) {
		t.Fatalf("err = %v, want the passkey refusal", err)
	}
	if d := lastRefusal(t, state); d == nil || d["stage"] != "rollback" {
		t.Fatalf("refusal not audited: %v", d)
	}
}

func TestTerminalApplyRefusedWhenThePasskeyFileWasDeleted(t *testing.T) {
	cfg, state := workspace(t)
	approvePlan(t, state, prodPlan, "Production")
	recordRequirement(t, state)
	withTerminal(t, "")
	err := cmdApply(context.Background(), []string{prodPlan, "-config", cfg})
	if err == nil || !strings.Contains(err.Error(), "Passkeys are required for protected environments") {
		t.Fatalf("err = %v, want the missing passkey store refusal", err)
	}
	err = cmdRollback(context.Background(), []string{prodPlan, "-config", cfg})
	if err == nil || !strings.Contains(err.Error(), "Passkeys are required for protected environments") {
		t.Fatalf("rollback err = %v, want the missing passkey store refusal", err)
	}
}

func TestTerminalApplyAndRollbackOfUnprotectedPlansNotGated(t *testing.T) {
	cfg, state := workspace(t)
	writePasskeyFile(t, state)
	withTerminal(t, "")
	// The Development plan reaches the action itself, which then reports
	// its own state (it was never approved) rather than a passkey refusal.
	for name, cmd := range map[string]func(context.Context, []string) error{"apply": cmdApply, "rollback": cmdRollback} {
		err := cmd(context.Background(), []string{devPlan, "-config", cfg})
		if err != nil && strings.Contains(err.Error(), "passkey") {
			t.Fatalf("%s of an unprotected plan: %v", name, err)
		}
	}
}

func TestTerminalApplyWithoutPasskeysUnchanged(t *testing.T) {
	cfg, state := workspace(t)
	withTerminal(t, "")
	for name, cmd := range map[string]func(context.Context, []string) error{"apply": cmdApply, "rollback": cmdRollback} {
		err := cmd(context.Background(), []string{prodPlan, "-config", cfg})
		if err != nil && strings.Contains(err.Error(), "passkey") {
			t.Fatalf("%s with no passkey: %v", name, err)
		}
	}
	if d := lastRefusal(t, state); d != nil {
		t.Fatalf("a refusal was audited with no passkey: %v", d)
	}
}

func TestFixAllSkipsProtectedPlansOncePasskeysExist(t *testing.T) {
	cfg, state := workspace(t)
	writePasskeyFile(t, state)
	// Only the Development plan prompts; the Production one is refused first.
	g, _ := testGate(nil, true, true, "Development\n")
	_ = fixAll(context.Background(), []string{"-config", cfg}, g)
	if rec := planState(t, state, prodPlan); rec.State != model.PlanPending || rec.Approval != nil {
		t.Fatalf("Production plan is %s, want pending", rec.State)
	}
	if d := lastRefusal(t, state); d == nil || !strings.Contains(d["reason"].(string), wantPasskeyMsg) {
		t.Fatalf("Production refusal not audited: %v", d)
	}
	if rec := planState(t, state, devPlan); rec.Approval == nil {
		t.Fatalf("Development plan was not handled: %s", rec.State)
	}
}
