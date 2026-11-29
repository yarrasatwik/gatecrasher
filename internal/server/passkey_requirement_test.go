package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yarrasatwik/gatecrasher/internal/audit"
	"github.com/yarrasatwik/gatecrasher/internal/model"
	"github.com/yarrasatwik/gatecrasher/internal/passkey"
)

// registeredDir registers one passkey in a fresh state directory and
// returns the directory and the authenticator.
func registeredDir(t *testing.T) (string, *softAuth) {
	t.Helper()
	h := newPKHarness(t)
	a := newSoftAuth(t, h.origin)
	h.registerFirst(a, "Laptop")
	if d := h.lastAudit(audit.ActionPasskeyRequired); d == nil || d["passkey"] != "Laptop" {
		t.Fatalf("first registration did not record the requirement: %v", d)
	}
	return h.dir, a
}

func TestDeletedPasskeyFileKeepsProtectedChangesRefused(t *testing.T) {
	dir, _ := registeredDir(t)
	if err := os.Remove(filepath.Join(dir, passkey.FileName)); err != nil {
		t.Fatal(err)
	}

	// gatecrasher serve restarts with the file gone.
	h := newPKHarnessAt(t, dir)
	if h.mgr.Count() != 0 {
		t.Fatalf("passkeys loaded = %d", h.mgr.Count())
	}
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	h.fb.addPlan(samplePlan("P2", true, false, model.PlanApproved))

	// The typed approval of the old flow is refused with the clear message.
	stamp := h.stamp("P1")
	h.wait()
	code, body := h.postForm("/plans/P1/approve", h.approveForm("P1", stamp, "", nil))
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, "Passkeys are required for protected environments (registered on ") ||
		!strings.Contains(body, "passkey store") || !strings.Contains(body, "Restore it") {
		t.Fatalf("typed approval after the passkey file was deleted = %d: %s", code, body)
	}
	if n := len(h.fb.called("approve")); n != 0 {
		t.Fatalf("backend approve called %d times", n)
	}
	if d := h.lastAudit(audit.ActionRefuse); d == nil || !strings.Contains(d["reason"].(string), "missing") {
		t.Errorf("refusal not audited: %v", d)
	}

	// Apply and assertion requests are refused the same way.
	stamp = h.stamp("P2")
	if code, body := h.postForm("/plans/P2/apply", url.Values{"rendered_at": {stamp}}); code != http.StatusUnprocessableEntity || !strings.Contains(body, "Passkeys are required") {
		t.Fatalf("apply after the passkey file was deleted = %d", code)
	}
	if n := len(h.fb.called("apply")); n != 0 {
		t.Fatal("applied with the passkey file deleted")
	}
	if st, res := h.postJSON("/passkeys/assert/begin", map[string]any{"purpose": "apply", "plan_id": "P2", "rendered_at": stamp}, true); st != http.StatusConflict ||
		!strings.Contains(res["error"].(string), "Passkeys are required") {
		t.Fatalf("assert/begin = %d %v", st, res)
	}

	// Registering a new passkey with the terminal code restores the normal path.
	a := newSoftAuth(t, h.origin)
	h.registerFirst(a, "Replacement")
	stamp = h.stamp("P1")
	h.wait()
	if code, body := h.postForm("/plans/P1/approve", h.signedApprove(a, "P1", stamp)); code != http.StatusSeeOther {
		t.Fatalf("approval with the new passkey = %d: %s", code, body)
	}
}

func TestEmptiedPasskeyFileKeepsProtectedChangesRefused(t *testing.T) {
	dir, _ := registeredDir(t)
	if err := os.WriteFile(filepath.Join(dir, passkey.FileName), []byte(`{"user_id":"AAAA","passkeys":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newPKHarnessAt(t, dir)
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	stamp := h.stamp("P1")
	h.wait()
	if code, body := h.postForm("/plans/P1/approve", h.approveForm("P1", stamp, "", nil)); code != http.StatusUnprocessableEntity || !strings.Contains(body, "Passkeys are required") {
		t.Fatalf("typed approval with an emptied passkey file = %d", code)
	}
}

func TestCorruptPasskeyFileStopsTheServer(t *testing.T) {
	dir, _ := registeredDir(t)
	if err := os.WriteFile(filepath.Join(dir, passkey.FileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := passkey.New(passkey.Config{Dir: dir, Origin: "http://localhost:8787"}); err == nil {
		t.Fatal("a corrupt passkey store was loaded")
	}
}

func TestTamperedAuditLogRefusesProtectedChanges(t *testing.T) {
	dir, a := registeredDir(t)
	h := newPKHarnessAt(t, dir)
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	stamp := h.stamp("P1")
	h.wait()
	form := h.signedApprove(a, "P1", stamp)

	// Rewrite the actor of the first entry; the chain no longer verifies.
	path := filepath.Join(dir, audit.FileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	edited := bytes.Replace(raw, []byte(`"actor":"tester"`), []byte(`"actor":"someone"`), 1)
	if bytes.Equal(edited, raw) {
		t.Fatal("nothing to edit in the audit log")
	}
	if err := os.WriteFile(path, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	code, body := h.postForm("/plans/P1/approve", form)
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, "audit log does not verify") {
		t.Fatalf("approval with a tampered audit log = %d", code)
	}
	if n := len(h.fb.called("approve")); n != 0 {
		t.Fatal("approved with a tampered audit log")
	}
	if st, _, _ := h.beginAssert(map[string]any{"purpose": "approve", "plan_id": "P1", "rendered_at": stamp}); st != http.StatusConflict {
		t.Fatalf("assert/begin with a tampered audit log = %d", st)
	}
}

func TestDeletingTheLastPasskeyRecordsTheRemoval(t *testing.T) {
	h := newPKHarness(t)
	a := newSoftAuth(t, h.origin)
	h.registerFirst(a, "Only")
	id := b64u(a.credID)
	st, cid, ch := h.beginAssert(map[string]any{"purpose": "delete", "cred_id": id})
	if st != http.StatusOK {
		t.Fatal("begin delete failed")
	}
	if st, _ := h.postJSON("/passkeys/delete", map[string]any{"cred_id": id, "challenge_id": cid, "assertion": a.assert(ch)}, true); st != http.StatusOK {
		t.Fatalf("delete with assertion = %d", st)
	}
	if d := h.lastAudit(audit.ActionPasskeyRequirementRemoved); d == nil || d["passkey"] != "Only" {
		t.Fatalf("removal of the requirement not audited: %v", d)
	}
	if need, err := h.mgr.Gate(); need || err != nil {
		t.Fatalf("Gate after removing the last passkey = %v, %v", need, err)
	}

	// The typed flow is back, also after a restart without the file.
	if err := os.Remove(filepath.Join(h.dir, passkey.FileName)); err != nil {
		t.Fatal(err)
	}
	h2 := newPKHarnessAt(t, h.dir)
	h2.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	stamp := h2.stamp("P1")
	h2.wait()
	if code, body := h2.postForm("/plans/P1/approve", h2.approveForm("P1", stamp, "", nil)); code != http.StatusSeeOther {
		t.Fatalf("typed approval after the requirement was removed = %d: %s", code, body)
	}
	raw, _ := json.Marshal(h2.fb.called("approve P1"))
	if !strings.Contains(string(raw), "approve P1") {
		t.Fatalf("backend approve calls = %s", raw)
	}
}
