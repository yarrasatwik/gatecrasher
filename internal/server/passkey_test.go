package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yarrasatwik/gatecrasher/internal/audit"
	"github.com/yarrasatwik/gatecrasher/internal/model"
	"github.com/yarrasatwik/gatecrasher/internal/passkey"
)

// ---- a software authenticator ----

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	}
	return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
}

func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }
func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }

// softAuth is a platform authenticator in software: an ECDSA P-256 key that
// builds attestation ("none") and assertion responses the way a browser
// would hand them over.
type softAuth struct {
	key    *ecdsa.PrivateKey
	credID []byte
	count  uint32
	origin string
	// uv is the user-verified flag it reports.
	uv bool
}

func newSoftAuth(t *testing.T, origin string) *softAuth {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &softAuth{key: k, credID: id, origin: origin, uv: true}
}

func rpHash() []byte { h := sha256.Sum256([]byte(passkey.RPID)); return h[:] }

func (a *softAuth) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.origin, "crossOrigin": false})
	return b
}

func (a *softAuth) flags(extra byte) byte {
	f := byte(0x01) | extra // user present
	if a.uv {
		f |= 0x04
	}
	return f
}

// attest answers navigator.credentials.create with a "none" attestation.
func (a *softAuth) attest(challenge string) map[string]any {
	pub, err := a.key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		panic(err)
	}
	x, y := pub[1:33], pub[33:65]
	cose := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	cose = append(cose, x...)
	cose = append(cose, 0x22, 0x58, 0x20)
	cose = append(cose, y...)
	auth := append([]byte{}, rpHash()...)
	auth = append(auth, a.flags(0x40), 0, 0, 0, 0) // attested credential data present, counter 0
	auth = append(auth, make([]byte, 16)...)       // AAGUID
	auth = append(auth, byte(len(a.credID)>>8), byte(len(a.credID)))
	auth = append(auth, a.credID...)
	auth = append(auth, cose...)
	obj := []byte{0xa3}
	obj = append(obj, cborText("fmt")...)
	obj = append(obj, cborText("none")...)
	obj = append(obj, cborText("attStmt")...)
	obj = append(obj, 0xa0)
	obj = append(obj, cborText("authData")...)
	obj = append(obj, cborBytes(auth)...)
	return map[string]any{"id": b64u(a.credID), "rawId": b64u(a.credID), "type": "public-key",
		"clientExtensionResults": map[string]any{},
		"response":               map[string]any{"attestationObject": b64u(obj), "clientDataJSON": b64u(a.clientData("webauthn.create", challenge))}}
}

// assert answers navigator.credentials.get for challenge. The counter is
// incremented on every use, as real authenticators do.
func (a *softAuth) assert(challenge string) map[string]any {
	a.count++
	return a.assertWith(challenge, a.count)
}

func (a *softAuth) assertWith(challenge string, counter uint32) map[string]any {
	auth := append([]byte{}, rpHash()...)
	auth = append(auth, a.flags(0))
	auth = binary.BigEndian.AppendUint32(auth, counter)
	cd := a.clientData("webauthn.get", challenge)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, auth...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		panic(err)
	}
	return map[string]any{"id": b64u(a.credID), "rawId": b64u(a.credID), "type": "public-key",
		"clientExtensionResults": map[string]any{},
		"response":               map[string]any{"authenticatorData": b64u(auth), "clientDataJSON": b64u(cd), "signature": b64u(sig)}}
}

// ---- harness ----

type pkHarness struct {
	t      *testing.T
	fb     *testBackend
	srv    *Server
	ts     *httptest.Server
	client *http.Client
	clock  *testClock
	mgr    *passkey.Manager
	dir    string
	port   string
	origin string
	host   string

	mu   sync.Mutex
	csrf string
	code string
	log  *audit.Log
}

func newPKHarness(t *testing.T) *pkHarness {
	t.Helper()
	return newPKHarnessAt(t, t.TempDir())
}

// newPKHarnessAt starts a server on the state directory dir, the way
// gatecrasher serve does after a restart.
func newPKHarnessAt(t *testing.T, dir string) *pkHarness {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	h := &pkHarness{t: t, fb: newTestBackend(), clock: newTestClock(), dir: dir, port: port,
		origin: "http://localhost:" + port, host: "localhost:" + port}
	if h.log, err = audit.Open(h.dir); err != nil {
		t.Fatal(err)
	}
	h.mgr, err = passkey.New(passkey.Config{Dir: h.dir, Origin: h.origin, Now: h.clock.Now,
		Audit: func(actor string, action audit.Action, subject string, details map[string]any) error {
			_, err := h.log.Append(actor, action, subject, details)
			return err
		},
		Announce: func(code string) { h.mu.Lock(); h.code = code; h.mu.Unlock() },
		Required: func() (passkey.Requirement, error) { return passkey.RecordedRequirement(h.dir, h.log) }})
	if err != nil {
		t.Fatal(err)
	}
	h.srv, err = New(Options{Backend: h.fb, Now: h.clock.Now, Passkeys: h.mgr, Operator: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	h.ts = httptest.NewUnstartedServer(h.srv.Handler())
	_ = h.ts.Listener.Close()
	h.ts.Listener = l
	h.ts.Start()
	h.client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(func() { h.ts.Close(); h.srv.Close() })
	return h
}

func (h *pkHarness) currentCode() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.code
}

func (h *pkHarness) do(req *http.Request) (int, string, http.Header) {
	h.t.Helper()
	h.mu.Lock()
	if h.csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: h.csrf})
	}
	h.mu.Unlock()
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == csrfCookie {
			h.mu.Lock()
			h.csrf = c.Value
			h.mu.Unlock()
		}
	}
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

// get is a browser GET at the localhost origin.
func (h *pkHarness) get(path string) (int, string, http.Header) {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, h.ts.URL+path, nil)
	req.Host = h.host
	return h.do(req)
}

func (h *pkHarness) token() string {
	h.t.Helper()
	h.get("/")
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.csrf == "" {
		h.t.Fatal("no CSRF cookie")
	}
	return h.csrf
}

// browser adds what a browser sends on a same-origin request.
func (h *pkHarness) browser(req *http.Request) {
	req.Host = h.host
	req.Header.Set("Origin", h.origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
}

func (h *pkHarness) postJSON(path string, body any, browser bool) (int, map[string]any) {
	h.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(csrfHeader, h.token())
	if browser {
		h.browser(req)
	} else {
		req.Host = h.host
	}
	code, out, _ := h.do(req)
	var m map[string]any
	_ = json.Unmarshal([]byte(out), &m)
	return code, m
}

func (h *pkHarness) postForm(path string, form url.Values) (int, string) {
	h.t.Helper()
	form.Set("csrf_token", h.token())
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.browser(req)
	code, body, _ := h.do(req)
	return code, body
}

// register runs the whole registration ceremony with authenticator a.
func (h *pkHarness) register(a *softAuth, code, label string, proof map[string]any) int {
	h.t.Helper()
	body := map[string]any{"code": code, "label": label}
	for k, v := range proof {
		body[k] = v
	}
	status, begun := h.postJSON("/passkeys/register/begin", body, true)
	if status != http.StatusOK {
		return status
	}
	opts := begun["options"].(map[string]any)["publicKey"].(map[string]any)
	status, _ = h.postJSON("/passkeys/register/finish", map[string]any{
		"session_id": begun["session_id"], "credential": a.attest(opts["challenge"].(string))}, true)
	return status
}

// beginAssert asks for a challenge for purpose and returns its ID and value.
func (h *pkHarness) beginAssert(req map[string]any) (int, string, string) {
	h.t.Helper()
	status, res := h.postJSON("/passkeys/assert/begin", req, true)
	if status != http.StatusOK {
		return status, "", ""
	}
	opts := res["options"].(map[string]any)["publicKey"].(map[string]any)
	return status, res["challenge_id"].(string), opts["challenge"].(string)
}

func (h *pkHarness) stamp(id string) string {
	h.t.Helper()
	_, page, _ := h.get("/plans")
	re := regexp.MustCompile(`action="/plans/` + regexp.QuoteMeta(id) + `/(?:approve|apply|rollback)"[\s\S]*?name="rendered_at" value="([^"]+)"`)
	m := re.FindStringSubmatch(page)
	if m == nil {
		h.t.Fatalf("no render timestamp for plan %s", id)
	}
	return m[1]
}

func (h *pkHarness) registerFirst(a *softAuth, label string) {
	h.t.Helper()
	if st := h.register(a, h.currentCode(), label, nil); st != http.StatusOK {
		h.t.Fatalf("registration failed: %d", st)
	}
}

// approveForm builds the approve POST a page would send after the person
// touched the authenticator.
func (h *pkHarness) approveForm(id, stamp, challengeID string, assertion map[string]any) url.Values {
	f := url.Values{"typed_env": {"Production"}, "typed_hash": {sampleHashSuffix}, "rendered_at": {stamp}}
	if challengeID != "" {
		f.Set("challenge_id", challengeID)
	}
	if assertion != nil {
		raw, _ := json.Marshal(assertion)
		f.Set("assertion", string(raw))
	}
	return f
}

// signedApprove performs begin -> sign -> returns the form fields for plan id.
func (h *pkHarness) signedApprove(a *softAuth, id, stamp string) url.Values {
	h.t.Helper()
	st, cid, ch := h.beginAssert(map[string]any{"purpose": "approve", "plan_id": id, "rendered_at": stamp})
	if st != http.StatusOK {
		h.t.Fatalf("assert/begin = %d", st)
	}
	return h.approveForm(id, stamp, cid, a.assert(ch))
}

func (h *pkHarness) wait() { h.clock.Advance(ProtectedApproveDelay + time.Second) }

func (h *pkHarness) lastAudit(action audit.Action) map[string]any {
	h.t.Helper()
	es, _ := h.log.Entries()
	for i := len(es) - 1; i >= 0; i-- {
		if es[i].Action == action {
			var d map[string]any
			_ = es[i].Decode(&d)
			if d == nil {
				d = map[string]any{}
			}
			d["_actor"] = es[i].Actor
			return d
		}
	}
	return nil
}

// ---- tests ----

func TestPasskeyRegistrationNeedsTheOneTimeCode(t *testing.T) {
	h := newPKHarness(t)
	a := newSoftAuth(t, h.origin)
	code := h.currentCode()
	if code == "" {
		t.Fatal("no registration code was announced")
	}

	for name, c := range map[string]string{"empty": "", "wrong": "AAAA-AAAA", "guess": "ABCD-EFGH"} {
		if c == code {
			continue
		}
		if st := h.register(a, c, "laptop", nil); st != http.StatusForbidden {
			t.Errorf("%s code: status %d, want 403", name, st)
		}
	}
	if h.mgr.Count() != 0 {
		t.Fatal("a passkey was stored without the code")
	}

	// A request that is not from the page in a browser is refused even with the code.
	if st, _ := h.postJSON("/passkeys/register/begin", map[string]any{"code": code}, false); st != http.StatusForbidden {
		t.Errorf("script registration = %d, want 403", st)
	}
	// So is one without the CSRF token.
	raw, _ := json.Marshal(map[string]any{"code": code})
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/passkeys/register/begin", bytes.NewReader(raw))
	h.token()
	h.browser(req)
	if st, _, _ := h.do(req); st != http.StatusForbidden {
		t.Errorf("registration without CSRF token = %d, want 403", st)
	}

	if st := h.register(a, code, "Laptop Hello", nil); st != http.StatusOK {
		t.Fatalf("registration with the code = %d", st)
	}
	if h.mgr.Count() != 1 {
		t.Fatalf("passkeys = %d, want 1", h.mgr.Count())
	}

	// The code is single-use: a fresh one was announced, and the old one is dead.
	if next := h.currentCode(); next == code || next == "" {
		t.Fatalf("code was not rotated after use (%q)", next)
	}
	b := newSoftAuth(t, h.origin)
	if st := h.register(b, code, "again", nil); st != http.StatusForbidden {
		t.Errorf("reused code = %d, want 403", st)
	}

	// Stored in the state dir, owner-only, with the audit entry.
	path := filepath.Join(h.dir, passkey.FileName)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("passkeys.json mode = %v, want 0600", st.Mode().Perm())
	}
	raw, _ = os.ReadFile(path)
	if !strings.Contains(string(raw), "Laptop Hello") || !strings.Contains(string(raw), "created_at") || !strings.Contains(string(raw), "publicKey") {
		t.Errorf("credential file lacks label, time or public key: %s", raw)
	}
	d := h.lastAudit(audit.ActionPasskeyRegister)
	if d == nil || d["passkey"] != "Laptop Hello" || d["passkey_id"] == "" {
		t.Errorf("registration not in the audit log: %v", d)
	}
	if ok, _, err := h.log.Verify(); !ok || err != nil {
		t.Error("audit chain broken")
	}
}

func TestWrongRegistrationCodesBurnTheCode(t *testing.T) {
	h := newPKHarness(t)
	a := newSoftAuth(t, h.origin)
	code := h.currentCode()
	for i := 0; i < 5; i++ {
		h.register(a, "WRONG-CODE", "x", nil)
	}
	if h.currentCode() == code {
		t.Fatal("five wrong codes did not burn the code")
	}
	if st := h.register(a, code, "x", nil); st != http.StatusForbidden {
		t.Fatalf("burned code accepted: %d", st)
	}
}

func TestApprovalWithoutPasskeysKeepsTypedFlowAndShowsNotice(t *testing.T) {
	h := newPKHarness(t)
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	_, page, _ := h.get("/plans")
	contains(t, page, "Register a passkey to require it for Production approvals", `href="/passkeys"`, `name="typed_env"`, ">Approve</button>")
	notContains(t, page, "Approve with passkey", `name="assertion"`)

	stamp := h.stamp("P1")
	h.wait()
	code, _ := h.postForm("/plans/P1/approve", h.approveForm("P1", stamp, "", nil))
	if code != http.StatusSeeOther {
		t.Fatalf("typed approval with no passkeys = %d, want 303", code)
	}
	if c := h.fb.called("approve P1"); len(c) != 1 {
		t.Fatalf("backend approve calls = %v", c)
	}
	if len(h.fb.called("approve+passkey")) != 0 {
		t.Fatal("passkey approval used with no passkeys")
	}
}

func TestPasskeysPageAndPlanCardOnceRegistered(t *testing.T) {
	h := newPKHarness(t)
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	_, page, _ := h.get("/passkeys")
	contains(t, page, "Register a passkey", `id="pk-code"`, "gatecrasher serve", `src="/static/passkey.js"`)
	h.registerFirst(newSoftAuth(t, h.origin), "Laptop")
	_, page, _ = h.get("/passkeys")
	contains(t, page, "Laptop", "Add another passkey")
	_, plans, _ := h.get("/plans")
	contains(t, plans, "Approve with passkey", "Your device will ask for your PIN or fingerprint.", `name="assertion"`, `name="typed_env"`, `data-unlock-after="3"`)
	notContains(t, plans, "Register a passkey to require it")
	code, js, _ := h.get("/static/passkey.js")
	if code != http.StatusOK || !strings.Contains(js, "navigator.credentials") {
		t.Fatalf("passkey.js = %d", code)
	}
}

func TestApprovalRefusedWithoutAssertionWhenPasskeysExist(t *testing.T) {
	h := newPKHarness(t)
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	h.registerFirst(newSoftAuth(t, h.origin), "Laptop")
	stamp := h.stamp("P1")
	h.wait()
	code, body := h.postForm("/plans/P1/approve", h.approveForm("P1", stamp, "", nil))
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, "passkey") {
		t.Fatalf("typed-only approval with a passkey registered = %d", code)
	}
	if n := len(h.fb.called("approve")); n != 0 {
		t.Fatalf("backend approve called %d times", n)
	}
	if d := h.lastAudit(audit.ActionRefuse); d == nil || d["channel"] != "web+passkey" {
		t.Errorf("refusal not audited: %v", d)
	}
	// A made-up challenge and assertion are refused too.
	f := h.approveForm("P1", stamp, "deadbeef", map[string]any{"id": "x"})
	if code, _ := h.postForm("/plans/P1/approve", f); code != http.StatusUnprocessableEntity {
		t.Fatalf("forged assertion = %d", code)
	}
	if n := len(h.fb.called("approve")); n != 0 {
		t.Fatalf("backend approve called %d times", n)
	}
}

func TestValidAssertionApprovesAndIsAudited(t *testing.T) {
	h := newPKHarness(t)
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	a := newSoftAuth(t, h.origin)
	h.registerFirst(a, "Laptop Hello")
	stamp := h.stamp("P1")
	h.wait()
	form := h.signedApprove(a, "P1", stamp)

	// Too early is still refused: the review delay stays.
	early := h.stamp("P1")
	f2 := h.signedApprove(a, "P1", early)
	if code, body := h.postForm("/plans/P1/approve", f2); code != http.StatusUnprocessableEntity || !strings.Contains(body, "review delay") {
		t.Fatalf("approval inside the delay = %d", code)
	}
	if n := len(h.fb.called("approve")); n != 0 {
		t.Fatal("approved inside the review delay")
	}

	// A script (no Origin, no Sec-Fetch-Site) cannot even with a valid assertion.
	form.Set("csrf_token", h.token())
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/plans/P1/approve", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Host = h.host
	if code, _, _ := h.do(req); code != http.StatusForbidden {
		t.Fatalf("script approval = %d, want 403", code)
	}

	code, body := h.postForm("/plans/P1/approve", form)
	if code != http.StatusSeeOther {
		t.Fatalf("valid assertion = %d: %s", code, body)
	}
	calls := h.fb.called("approve+passkey P1")
	if len(calls) != 1 || !strings.Contains(calls[0], "passkey=Laptop Hello/"+b64u(a.credID)[:8]) || !strings.Contains(calls[0], "by=tester") {
		t.Fatalf("passkey approve calls = %v", calls)
	}
	if n := len(h.fb.called("approve P1")); n != 0 {
		t.Fatal("plain approve also called")
	}
	if d := h.lastAudit(audit.ActionPasskeyUse); d == nil || d["purpose"] != "approve" || d["passkey"] != "Laptop Hello" {
		t.Errorf("passkey use not audited: %v", d)
	}
}

func TestAssertionBoundToThePlanAndHash(t *testing.T) {
	h := newPKHarness(t)
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	h.fb.addPlan(samplePlan("P2", true, false, model.PlanPending))
	a := newSoftAuth(t, h.origin)
	h.registerFirst(a, "Laptop")
	s1 := h.stamp("P1")
	h.wait()

	// A challenge issued for P2 cannot approve P1.
	s2 := h.stamp("P2")
	st, cid, ch := h.beginAssert(map[string]any{"purpose": "approve", "plan_id": "P2", "rendered_at": s2})
	if st != http.StatusOK {
		t.Fatalf("begin = %d", st)
	}
	h.wait()
	if code, body := h.postForm("/plans/P1/approve", h.approveForm("P1", s1, cid, a.assert(ch))); code != http.StatusUnprocessableEntity || !strings.Contains(body, "issued for something else") {
		t.Fatalf("assertion for another plan = %d, want 422 with a binding error", code)
	}

	// A challenge for approve cannot apply or roll back, and one for P1 with
	// another render timestamp cannot be used with this one.
	st, cid, ch = h.beginAssert(map[string]any{"purpose": "apply", "plan_id": "P1", "rendered_at": s1})
	if st != http.StatusOK {
		t.Fatalf("begin apply = %d", st)
	}
	if code, _ := h.postForm("/plans/P1/approve", h.approveForm("P1", s1, cid, a.assert(ch))); code != http.StatusUnprocessableEntity {
		t.Fatalf("apply challenge used to approve = %d", code)
	}
	other := h.stamp("P1")
	h.clock.Advance(time.Second)
	_, cid, ch = h.beginAssert(map[string]any{"purpose": "approve", "plan_id": "P1", "rendered_at": other})
	h.wait()
	if code, _ := h.postForm("/plans/P1/approve", h.approveForm("P1", s1, cid, a.assert(ch))); code != http.StatusUnprocessableEntity {
		t.Fatalf("assertion bound to another render timestamp = %d", code)
	}

	// A signature over some other challenge is refused by signature check.
	_, cid, _ = h.beginAssert(map[string]any{"purpose": "approve", "plan_id": "P1", "rendered_at": s1})
	other2 := b64u([]byte("some other challenge value of 32b"))
	if code, _ := h.postForm("/plans/P1/approve", h.approveForm("P1", s1, cid, a.assert(other2))); code != http.StatusUnprocessableEntity {
		t.Fatalf("assertion over the wrong challenge = %d", code)
	}

	// A plan that changed (new hash) after the page was rendered is refused.
	st, cid, ch = h.beginAssert(map[string]any{"purpose": "approve", "plan_id": "P1", "rendered_at": s1})
	if st != http.StatusOK {
		t.Fatal("begin failed")
	}
	h.fb.mu.Lock()
	h.fb.plans["P1"].Plan.Hash = "ffffffffffffffffffffffffffffcdef"
	h.fb.mu.Unlock()
	if code, _ := h.postForm("/plans/P1/approve", h.approveForm("P1", s1, cid, a.assert(ch))); code != http.StatusUnprocessableEntity {
		t.Fatalf("assertion after the plan hash changed = %d", code)
	}
	if n := len(h.fb.called("approve")); n != 0 {
		t.Fatalf("backend approve called %d times by refused requests", n)
	}
}

func TestReplayedChallengeIsRefused(t *testing.T) {
	h := newPKHarness(t)
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	a := newSoftAuth(t, h.origin)
	h.registerFirst(a, "Laptop")
	stamp := h.stamp("P1")
	h.wait()
	form := h.signedApprove(a, "P1", stamp)
	if code, _ := h.postForm("/plans/P1/approve", form); code != http.StatusSeeOther {
		t.Fatalf("first use = %d", code)
	}
	// Put the plan back to pending and replay the very same request.
	h.fb.setState("P1", model.PlanPending)
	if code, body := h.postForm("/plans/P1/approve", form); code != http.StatusUnprocessableEntity || !strings.Contains(body, "already used") {
		t.Fatalf("replay = %d, want 422 (%s)", code, body)
	}
	if n := len(h.fb.called("approve+passkey")); n != 1 {
		t.Fatalf("backend approvals = %d, want exactly 1", n)
	}
}

func TestExpiredChallengeAndCloneAndUserVerification(t *testing.T) {
	h := newPKHarness(t)
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	a := newSoftAuth(t, h.origin)
	h.registerFirst(a, "Laptop")
	stamp := h.stamp("P1")
	h.wait()

	// Expires in 2 minutes.
	st, cid, ch := h.beginAssert(map[string]any{"purpose": "approve", "plan_id": "P1", "rendered_at": stamp})
	if st != http.StatusOK {
		t.Fatal("begin failed")
	}
	h.clock.Advance(passkey.ChallengeTTL + time.Second)
	if code, _ := h.postForm("/plans/P1/approve", h.approveForm("P1", stamp, cid, a.assert(ch))); code != http.StatusUnprocessableEntity {
		t.Fatalf("expired challenge = %d", code)
	}

	// The user-verified flag is required.
	stamp = h.stamp("P1")
	h.wait()
	a.uv = false
	_, cid, ch = h.beginAssert(map[string]any{"purpose": "approve", "plan_id": "P1", "rendered_at": stamp})
	if code, body := h.postForm("/plans/P1/approve", h.approveForm("P1", stamp, cid, a.assert(ch))); code != http.StatusUnprocessableEntity || !strings.Contains(body, "not accepted") {
		t.Fatalf("assertion without user verification = %d %s", code, body)
	}
	a.uv = true

	// A counter that does not increase is a possible clone.
	good := h.signedApprove(a, "P1", stamp) // count moves forward
	if code, _ := h.postForm("/plans/P1/approve", good); code != http.StatusSeeOther {
		t.Fatalf("valid assertion = %d", code)
	}
	h.fb.setState("P1", model.PlanPending)
	stamp = h.stamp("P1")
	h.wait()
	_, cid, ch = h.beginAssert(map[string]any{"purpose": "approve", "plan_id": "P1", "rendered_at": stamp})
	if code, body := h.postForm("/plans/P1/approve", h.approveForm("P1", stamp, cid, a.assertWith(ch, a.count))); code != http.StatusUnprocessableEntity || !strings.Contains(body, "clone") {
		t.Fatalf("repeated sign count = %d", code)
	}
	// An assertion from a key that was never registered is refused.
	stranger := newSoftAuth(t, h.origin)
	_, cid, ch = h.beginAssert(map[string]any{"purpose": "approve", "plan_id": "P1", "rendered_at": stamp})
	if code, _ := h.postForm("/plans/P1/approve", h.approveForm("P1", stamp, cid, stranger.assert(ch))); code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown credential = %d", code)
	}
	if n := len(h.fb.called("approve+passkey")); n != 1 {
		t.Fatalf("backend approvals = %d, want 1", n)
	}
}

func TestApplyAndRollbackNeedAnAssertionToo(t *testing.T) {
	h := newPKHarness(t)
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanApproved))
	a := newSoftAuth(t, h.origin)
	h.registerFirst(a, "Laptop")
	_, page, _ := h.get("/plans")
	contains(t, page, "Apply with passkey")

	stamp := h.stamp("P1")
	if code, _ := h.postForm("/plans/P1/apply", url.Values{"rendered_at": {stamp}}); code != http.StatusUnprocessableEntity {
		t.Fatalf("apply without assertion = %d", code)
	}
	if n := len(h.fb.called("apply")); n != 0 {
		t.Fatal("applied without an assertion")
	}
	st, cid, ch := h.beginAssert(map[string]any{"purpose": "apply", "plan_id": "P1", "rendered_at": stamp})
	if st != http.StatusOK {
		t.Fatal("begin failed")
	}
	raw, _ := json.Marshal(a.assert(ch))
	if code, body := h.postForm("/plans/P1/apply", url.Values{"rendered_at": {stamp}, "challenge_id": {cid}, "assertion": {string(raw)}}); code != http.StatusSeeOther {
		t.Fatalf("apply with assertion = %d: %s", code, body)
	}
	if n := len(h.fb.called("apply")); n != 1 {
		t.Fatalf("apply calls = %d", n)
	}

	// Roll back: refused without, accepted with.
	_, page, _ = h.get("/plans")
	contains(t, page, "Roll back with passkey")
	stamp = h.stamp("P1")
	if code, _ := h.postForm("/plans/P1/rollback", url.Values{"rendered_at": {stamp}}); code != http.StatusUnprocessableEntity {
		t.Fatalf("rollback without assertion = %d", code)
	}
	_, cid, ch = h.beginAssert(map[string]any{"purpose": "rollback", "plan_id": "P1", "rendered_at": stamp})
	raw, _ = json.Marshal(a.assert(ch))
	if code, _ := h.postForm("/plans/P1/rollback", url.Values{"rendered_at": {stamp}, "challenge_id": {cid}, "assertion": {string(raw)}}); code != http.StatusSeeOther {
		t.Fatalf("rollback with assertion = %d", code)
	}
	if n := len(h.fb.called("rollback")); n != 1 {
		t.Fatalf("rollback calls = %d", n)
	}
}

func TestAddingAndDeletingNeedAPasskey(t *testing.T) {
	h := newPKHarness(t)
	a := newSoftAuth(t, h.origin)
	h.registerFirst(a, "First")

	// A second passkey needs the new code AND an assertion from the first.
	b := newSoftAuth(t, h.origin)
	if st := h.register(b, h.currentCode(), "Second", nil); st != http.StatusForbidden {
		t.Fatalf("adding a passkey without an assertion = %d, want 403", st)
	}
	st, cid, ch := h.beginAssert(map[string]any{"purpose": "add"})
	if st != http.StatusOK {
		t.Fatalf("assert/begin add = %d", st)
	}
	proof := map[string]any{"challenge_id": cid, "assertion": a.assert(ch)}
	if st := h.register(b, h.currentCode(), "Second", proof); st != http.StatusOK {
		t.Fatalf("adding with a passkey = %d", st)
	}
	if h.mgr.Count() != 2 {
		t.Fatalf("passkeys = %d", h.mgr.Count())
	}

	// Deleting needs an assertion bound to that credential.
	id := b64u(b.credID)
	if st, _ := h.postJSON("/passkeys/delete", map[string]any{"cred_id": id}, true); st != http.StatusForbidden {
		t.Fatalf("delete without assertion = %d", st)
	}
	st, cid, ch = h.beginAssert(map[string]any{"purpose": "delete", "cred_id": b64u(a.credID)})
	if st != http.StatusOK {
		t.Fatal("begin delete failed")
	}
	if st, _ := h.postJSON("/passkeys/delete", map[string]any{"cred_id": id, "challenge_id": cid, "assertion": a.assert(ch)}, true); st != http.StatusForbidden {
		t.Fatalf("assertion for another credential deleted this one = %d", st)
	}
	st, cid, ch = h.beginAssert(map[string]any{"purpose": "delete", "cred_id": id})
	if st != http.StatusOK {
		t.Fatal("begin delete failed")
	}
	if st, _ := h.postJSON("/passkeys/delete", map[string]any{"cred_id": id, "challenge_id": cid, "assertion": a.assert(ch)}, true); st != http.StatusOK {
		t.Fatalf("delete with assertion = %d", st)
	}
	if h.mgr.Count() != 1 {
		t.Fatalf("passkeys = %d after delete", h.mgr.Count())
	}
	if d := h.lastAudit(audit.ActionPasskeyDelete); d == nil || d["passkey"] != "Second" {
		t.Errorf("delete not audited: %v", d)
	}
}

func TestLocalhostHostAcceptedOthersRefused(t *testing.T) {
	h := newPKHarness(t)
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	hostGet := func(host, path string) (int, http.Header) {
		req, _ := http.NewRequest(http.MethodGet, h.ts.URL+path, nil)
		req.Host = host
		code, _, hdr := h.do(req)
		return code, hdr
	}
	if code, _ := hostGet("localhost:"+h.port, "/passkeys"); code != http.StatusOK {
		t.Errorf("Host localhost = %d, want 200", code)
	}
	if code, _ := hostGet("localhost", "/"); code != http.StatusOK {
		t.Errorf("Host localhost (no port) = %d, want 200", code)
	}
	for _, bad := range []string{"evil.example:" + h.port, "localhost.evil.example", "evil.example", "127.0.0.1.evil.example:" + h.port} {
		if code, _ := hostGet(bad, "/"); code != http.StatusForbidden {
			t.Errorf("Host %q = %d, want 403", bad, code)
		}
	}
	// An IP address is redirected to the localhost origin the passkeys need.
	code, hdr := hostGet("127.0.0.1:"+h.port, "/plans?x=1")
	if code != http.StatusTemporaryRedirect || hdr.Get("Location") != "http://localhost:"+h.port+"/plans?x=1" {
		t.Errorf("127.0.0.1 = %d %q, want redirect to localhost", code, hdr.Get("Location"))
	}

	// Same-origin: a form from another origin is refused even at localhost.
	form := url.Values{"csrf_token": {h.token()}, "typed_env": {"Production"}}
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/plans/P1/approve", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Host = h.host
	req.Header.Set("Origin", "http://evil.example")
	if code, _, _ := h.do(req); code != http.StatusForbidden {
		t.Errorf("cross-origin POST = %d, want 403", code)
	}
	// And a registered-origin check: an assertion made for another origin fails.
	a := newSoftAuth(t, h.origin)
	h.registerFirst(a, "Laptop")
	stamp := h.stamp("P1")
	h.wait()
	_, cid, ch := h.beginAssert(map[string]any{"purpose": "approve", "plan_id": "P1", "rendered_at": stamp})
	a.origin = "http://localhost:1"
	if code, _ := h.postForm("/plans/P1/approve", h.approveForm("P1", stamp, cid, a.assert(ch))); code != http.StatusUnprocessableEntity {
		t.Errorf("assertion from another origin = %d, want 422", code)
	}
}

func TestPasskeysDisabledMeansNoRoutesOrNotice(t *testing.T) {
	h := newHarness(t, nil)
	h.fb.addPlan(samplePlan("P1", true, false, model.PlanPending))
	_, page, _ := h.get("/plans")
	notContains(t, page, "Register a passkey", "passkey.js")
	tok := h.token()
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/passkeys/assert/begin", strings.NewReader("{}"))
	req.Header.Set(csrfHeader, tok)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if code, _, _ := h.do(req); code != http.StatusNotFound {
		t.Errorf("passkey endpoint while disabled = %d, want 404", code)
	}
}
