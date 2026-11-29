package passkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/yarrasatwik/gatecrasher/internal/audit"
	"github.com/yarrasatwik/gatecrasher/internal/writekey"
)

const testOrigin = "http://localhost:8787"

// ---- a virtual authenticator ----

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

// authenticator is a platform authenticator in software: an ECDSA P-256 key
// that builds "none" attestations and assertions the way a browser hands
// them to the server. Its fields can be changed to build bad responses.
type authenticator struct {
	key    *ecdsa.PrivateKey
	credID []byte
	count  uint32
	origin string
	rpID   string
	uv     bool
}

func newAuthenticator(t *testing.T) *authenticator {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return &authenticator{key: k, credID: id, origin: testOrigin, rpID: RPID, uv: true}
}

func (a *authenticator) rpHash() []byte { h := sha256.Sum256([]byte(a.rpID)); return h[:] }

func (a *authenticator) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.origin, "crossOrigin": false})
	return b
}

func (a *authenticator) flags(extra byte) byte {
	f := byte(0x01) | extra // user present
	if a.uv {
		f |= 0x04
	}
	return f
}

// attest answers navigator.credentials.create with a "none" attestation.
func (a *authenticator) attest(t *testing.T, challenge string) []byte {
	t.Helper()
	pub, err := a.key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	cose := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	cose = append(cose, pub[1:33]...)
	cose = append(cose, 0x22, 0x58, 0x20)
	cose = append(cose, pub[33:65]...)
	auth := append([]byte{}, a.rpHash()...)
	auth = append(auth, a.flags(0x40), 0, 0, 0, 0) // attested credential data, counter 0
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
	raw, _ := json.Marshal(map[string]any{"id": b64u(a.credID), "rawId": b64u(a.credID), "type": "public-key",
		"clientExtensionResults": map[string]any{},
		"response":               map[string]any{"attestationObject": b64u(obj), "clientDataJSON": b64u(a.clientData("webauthn.create", challenge))}})
	return raw
}

// assert answers navigator.credentials.get, incrementing the counter.
func (a *authenticator) assert(challenge string) []byte {
	a.count++
	return a.assertWith(challenge, a.count, false)
}

// assertWith signs authData || sha256(clientDataJSON) with counter; tamper
// flips one bit of the signature.
func (a *authenticator) assertWith(challenge string, counter uint32, tamper bool) []byte {
	auth := append([]byte{}, a.rpHash()...)
	auth = append(auth, a.flags(0))
	auth = binary.BigEndian.AppendUint32(auth, counter)
	cd := a.clientData("webauthn.get", challenge)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, auth...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		panic(err)
	}
	if tamper {
		sig[len(sig)-1] ^= 0x01
	}
	raw, _ := json.Marshal(map[string]any{"id": b64u(a.credID), "rawId": b64u(a.credID), "type": "public-key",
		"clientExtensionResults": map[string]any{},
		"response":               map[string]any{"authenticatorData": b64u(auth), "clientDataJSON": b64u(cd), "signature": b64u(sig)}})
	return raw
}

// ---- harness ----

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type harness struct {
	t     *testing.T
	m     *Manager
	dir   string
	clock *testClock
	log   *audit.Log

	mu    sync.Mutex
	code  string
	codes int
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessAt(t, t.TempDir())
}

func newHarnessAt(t *testing.T, dir string) *harness {
	t.Helper()
	h := &harness{t: t, dir: dir, clock: &testClock{now: time.Now()}}
	var err error
	if h.log, err = audit.Open(dir); err != nil {
		t.Fatal(err)
	}
	h.m, err = New(Config{Dir: dir, Origin: testOrigin, Now: h.clock.Now,
		Audit: func(actor string, action audit.Action, subject string, details map[string]any) error {
			_, err := h.log.Append(actor, action, subject, details)
			return err
		},
		Announce: func(code string) { h.mu.Lock(); h.code = code; h.codes++; h.mu.Unlock() },
		Required: func() (Requirement, error) { return RecordedRequirement(dir, h.log) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) currentCode() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.code
}

func challengeOf(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &m); err != nil || m.PublicKey.Challenge == "" {
		t.Fatalf("no challenge in %s", raw)
	}
	return m.PublicKey.Challenge
}

func (h *harness) register(a *authenticator, label string) (Info, error) {
	h.t.Helper()
	creation, sid, err := h.m.BeginRegistration(h.currentCode(), label)
	if err != nil {
		return Info{}, err
	}
	return h.m.FinishRegistration(sid, a.attest(h.t, challengeOf(h.t, creation)), "tester")
}

func (h *harness) mustRegister(a *authenticator, label string) Info {
	h.t.Helper()
	info, err := h.register(a, label)
	if err != nil {
		h.t.Fatalf("register: %v", err)
	}
	return info
}

func (h *harness) begin(b Binding) (string, string) {
	h.t.Helper()
	assertion, id, err := h.m.BeginAssertion(b)
	if err != nil {
		h.t.Fatalf("BeginAssertion: %v", err)
	}
	return id, challengeOf(h.t, assertion)
}

func (h *harness) actions() []audit.Action {
	h.t.Helper()
	es, err := h.log.Entries()
	if err != nil {
		h.t.Fatal(err)
	}
	var out []audit.Action
	for _, e := range es {
		out = append(out, e.Action)
	}
	return out
}

var approveP1 = Binding{Purpose: "approve", PlanID: "plan-1", PlanHash: "abcdef", Stamp: "stamp-1"}

// ---- tests ----

func TestRegisterAndAssert(t *testing.T) {
	h := newHarness(t)
	a := newAuthenticator(t)
	code := h.currentCode()
	if len(code) != codeLen+1 || code[codeLen/2] != '-' {
		t.Fatalf("registration code %q", code)
	}
	info := h.mustRegister(a, "  Laptop\x00 Hello ")
	if info.Label != "Laptop Hello" || info.IDPrefix != b64u(a.credID)[:8] || info.ID != b64u(a.credID) {
		t.Fatalf("info = %+v", info)
	}
	if h.m.Count() != 1 || Count(h.dir) != 1 || len(h.m.Passkeys()) != 1 {
		t.Fatal("passkey not stored")
	}
	if list, err := List(h.dir); err != nil || len(list) != 1 || list[0].Label != "Laptop Hello" {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if h.currentCode() == code {
		t.Fatal("the registration code was not rotated after use")
	}
	if h.m.Origin() != testOrigin {
		t.Fatalf("Origin = %q", h.m.Origin())
	}

	id, ch := h.begin(approveP1)
	got, err := h.m.VerifyAssertion(id, approveP1, a.assert(ch), "tester")
	if err != nil {
		t.Fatalf("VerifyAssertion: %v", err)
	}
	if got.Label != "Laptop Hello" || got.SignCount != 1 {
		t.Fatalf("info after assertion = %+v", got)
	}
	// The new sign count is persisted.
	if list, _ := List(h.dir); list[0].SignCount != 1 {
		t.Fatalf("stored sign count = %d", list[0].SignCount)
	}
	want := []audit.Action{audit.ActionPasskeyRequired, audit.ActionPasskeyRegister, audit.ActionPasskeyUse}
	if got := h.actions(); len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("audit actions = %v, want %v", got, want)
	}

	// A restarted manager loads the same passkey and still accepts it.
	h2 := newHarnessAt(t, h.dir)
	id, ch = h2.begin(approveP1)
	if _, err := h2.m.VerifyAssertion(id, approveP1, a.assert(ch), "tester"); err != nil {
		t.Fatalf("after restart: %v", err)
	}
}

func TestSecondPasskeyIsNotARequirementRecord(t *testing.T) {
	h := newHarness(t)
	h.mustRegister(newAuthenticator(t), "")
	h.mustRegister(newAuthenticator(t), "")
	n := 0
	for _, a := range h.actions() {
		if a == audit.ActionPasskeyRequired {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("passkey-required entries = %d, want 1", n)
	}
	if ps := h.m.Passkeys(); ps[0].Label != "passkey 1" || ps[1].Label != "passkey 2" {
		t.Fatalf("default labels = %q, %q", ps[0].Label, ps[1].Label)
	}
}

func TestWrongOriginRefused(t *testing.T) {
	h := newHarness(t)
	a := newAuthenticator(t)
	a.origin = "http://localhost:9999"
	if _, err := h.register(a, "x"); !errors.Is(err, ErrAssertion) || !strings.Contains(err.Error(), "origin") {
		t.Fatalf("registration from another origin: %v", err)
	}
	a.origin = testOrigin
	h.mustRegister(a, "x")
	a.origin = "http://evil.localhost:8787"
	id, ch := h.begin(approveP1)
	if _, err := h.m.VerifyAssertion(id, approveP1, a.assert(ch), "tester"); !errors.Is(err, ErrAssertion) || !strings.Contains(err.Error(), "origin") {
		t.Fatalf("assertion from another origin: %v", err)
	}
}

func TestWrongRPIDRefused(t *testing.T) {
	h := newHarness(t)
	a := newAuthenticator(t)
	a.rpID = "example.com"
	if _, err := h.register(a, "x"); !errors.Is(err, ErrAssertion) {
		t.Fatalf("registration for another RP ID: %v", err)
	}
	a.rpID = RPID
	h.mustRegister(a, "x")
	a.rpID = "127.0.0.1"
	id, ch := h.begin(approveP1)
	if _, err := h.m.VerifyAssertion(id, approveP1, a.assert(ch), "tester"); !errors.Is(err, ErrAssertion) {
		t.Fatalf("assertion for another RP ID: %v", err)
	}
}

func TestChallengeIsSingleUse(t *testing.T) {
	h := newHarness(t)
	a := newAuthenticator(t)
	h.mustRegister(a, "x")
	id, ch := h.begin(approveP1)
	body := a.assert(ch)
	if _, err := h.m.VerifyAssertion(id, approveP1, body, "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.VerifyAssertion(id, approveP1, body, "tester"); !errors.Is(err, ErrChallenge) {
		t.Fatalf("replayed assertion: %v", err)
	}
	// A failed check consumes the challenge too.
	id, ch = h.begin(approveP1)
	if _, err := h.m.VerifyAssertion(id, approveP1, []byte("{"), "tester"); !errors.Is(err, ErrAssertion) {
		t.Fatalf("garbage assertion: %v", err)
	}
	if _, err := h.m.VerifyAssertion(id, approveP1, a.assert(ch), "tester"); !errors.Is(err, ErrChallenge) {
		t.Fatalf("challenge reused after a failed check: %v", err)
	}
	if _, err := h.m.VerifyAssertion("nope", approveP1, a.assert(ch), "tester"); !errors.Is(err, ErrChallenge) {
		t.Fatalf("unknown challenge: %v", err)
	}
}

func TestExpiredChallengeRefused(t *testing.T) {
	h := newHarness(t)
	a := newAuthenticator(t)
	h.mustRegister(a, "x")
	id, ch := h.begin(approveP1)
	h.clock.Advance(ChallengeTTL - time.Second)
	if _, err := h.m.VerifyAssertion(id, approveP1, a.assert(ch), "tester"); err != nil {
		t.Fatalf("inside the TTL: %v", err)
	}
	id, ch = h.begin(approveP1)
	h.clock.Advance(ChallengeTTL + time.Second)
	if _, err := h.m.VerifyAssertion(id, approveP1, a.assert(ch), "tester"); !errors.Is(err, ErrChallenge) {
		t.Fatalf("expired challenge: %v", err)
	}
	// Expired challenges are collected.
	h.begin(approveP1)
	h.clock.Advance(ChallengeTTL + time.Second)
	h.begin(approveP1)
	h.m.mu.Lock()
	n := len(h.m.challenges)
	h.m.mu.Unlock()
	if n != 1 {
		t.Fatalf("pending challenges = %d, want 1", n)
	}
}

func TestChallengeBoundToWhatIsApproved(t *testing.T) {
	h := newHarness(t)
	a := newAuthenticator(t)
	h.mustRegister(a, "x")
	others := map[string]Binding{
		"plan":    {Purpose: "approve", PlanID: "plan-2", PlanHash: "abcdef", Stamp: "stamp-1"},
		"hash":    {Purpose: "approve", PlanID: "plan-1", PlanHash: "abcde0", Stamp: "stamp-1"},
		"action":  {Purpose: "apply", PlanID: "plan-1", PlanHash: "abcdef", Stamp: "stamp-1"},
		"stamp":   {Purpose: "approve", PlanID: "plan-1", PlanHash: "abcdef", Stamp: "stamp-2"},
		"subject": {Purpose: "approve", PlanID: "plan-1", PlanHash: "abcdef", Stamp: "stamp-1", Subject: "x"},
	}
	for name, other := range others {
		id, ch := h.begin(approveP1)
		if _, err := h.m.VerifyAssertion(id, other, a.assert(ch), "tester"); !errors.Is(err, ErrChallenge) {
			t.Errorf("challenge for approve plan-1 used for another %s: %v", name, err)
		}
	}
	// The challenge value itself depends on the binding.
	_, c1 := h.begin(approveP1)
	_, c2 := h.begin(others["hash"])
	if c1 == c2 {
		t.Fatal("two bindings produced the same challenge")
	}
	// A signature over another challenge is refused by the library check.
	id, _ := h.begin(approveP1)
	if _, err := h.m.VerifyAssertion(id, approveP1, a.assert(c1), "tester"); !errors.Is(err, ErrAssertion) {
		t.Fatalf("assertion over another challenge: %v", err)
	}
}

func TestUserVerificationRequired(t *testing.T) {
	h := newHarness(t)
	a := newAuthenticator(t)
	a.uv = false
	if _, err := h.register(a, "x"); err == nil {
		t.Fatal("registration without user verification accepted")
	}
	if h.m.Count() != 0 {
		t.Fatal("stored a passkey without user verification")
	}
	a.uv = true
	h.mustRegister(a, "x")
	a.uv = false
	id, ch := h.begin(approveP1)
	if _, err := h.m.VerifyAssertion(id, approveP1, a.assert(ch), "tester"); err == nil {
		t.Fatal("assertion without user verification accepted")
	}
}

func TestTamperedSignatureRefused(t *testing.T) {
	h := newHarness(t)
	a := newAuthenticator(t)
	h.mustRegister(a, "x")
	id, ch := h.begin(approveP1)
	if _, err := h.m.VerifyAssertion(id, approveP1, a.assertWith(ch, 1, true), "tester"); !errors.Is(err, ErrAssertion) || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered signature: %v", err)
	}
	// Another key with the same credential ID is refused too.
	other := newAuthenticator(t)
	other.credID = a.credID
	id, ch = h.begin(approveP1)
	if _, err := h.m.VerifyAssertion(id, approveP1, other.assert(ch), "tester"); !errors.Is(err, ErrAssertion) {
		t.Fatalf("signature from another key: %v", err)
	}
	// An unregistered credential is refused.
	id, ch = h.begin(approveP1)
	if _, err := h.m.VerifyAssertion(id, approveP1, newAuthenticator(t).assert(ch), "tester"); !errors.Is(err, ErrAssertion) {
		t.Fatalf("unregistered credential: %v", err)
	}
}

func TestSignCountRegressionRefused(t *testing.T) {
	h := newHarness(t)
	a := newAuthenticator(t)
	h.mustRegister(a, "x")

	// Authenticators without a counter always report 0; that is accepted.
	for i := 0; i < 2; i++ {
		id, ch := h.begin(approveP1)
		if _, err := h.m.VerifyAssertion(id, approveP1, a.assertWith(ch, 0, false), "tester"); err != nil {
			t.Fatalf("zero counter: %v", err)
		}
	}
	id, ch := h.begin(approveP1)
	if _, err := h.m.VerifyAssertion(id, approveP1, a.assertWith(ch, 5, false), "tester"); err != nil {
		t.Fatalf("counter 5: %v", err)
	}
	// A counter that does not increase is a possible clone.
	for _, n := range []uint32{5, 3} {
		id, ch = h.begin(approveP1)
		_, err := h.m.VerifyAssertion(id, approveP1, a.assertWith(ch, n, false), "tester")
		if !errors.Is(err, ErrAssertion) || !strings.Contains(err.Error(), "clone") {
			t.Fatalf("counter %d after 5: %v", n, err)
		}
	}
	if list, _ := List(h.dir); list[0].SignCount != 5 {
		t.Fatalf("stored sign count = %d, want 5", list[0].SignCount)
	}
	id, ch = h.begin(approveP1)
	if _, err := h.m.VerifyAssertion(id, approveP1, a.assertWith(ch, 6, false), "tester"); err != nil {
		t.Fatalf("counter 6: %v", err)
	}
}

func TestRegistrationCode(t *testing.T) {
	h := newHarness(t)
	a := newAuthenticator(t)
	code := h.currentCode()
	if _, _, err := h.m.BeginRegistration("", "x"); !errors.Is(err, ErrBadCode) {
		t.Fatalf("empty code: %v", err)
	}
	// Lower case, spaces and no dash are accepted.
	creation, sid, err := h.m.BeginRegistration(" "+strings.ToLower(strings.ReplaceAll(code, "-", " "))+" ", "x")
	if err != nil {
		t.Fatalf("normalised code: %v", err)
	}
	// A wrong code burns the code after maxCodeFailures tries, which also
	// invalidates the registration already begun.
	for i := 0; i < maxCodeFailures; i++ {
		if _, _, err := h.m.BeginRegistration("WRONG", "x"); !errors.Is(err, ErrBadCode) {
			t.Fatal(err)
		}
	}
	if h.currentCode() == code {
		t.Fatal("the code was not burned")
	}
	if _, err := h.m.FinishRegistration(sid, a.attest(t, challengeOf(t, creation)), "tester"); !errors.Is(err, ErrBadCode) {
		t.Fatalf("registration begun with a burned code: %v", err)
	}
	if _, _, err := h.m.BeginRegistration(code, "x"); !errors.Is(err, ErrBadCode) {
		t.Fatalf("burned code: %v", err)
	}

	// Registration sessions are single use and expire.
	creation, sid, err = h.m.BeginRegistration(h.currentCode(), "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.FinishRegistration(sid, []byte("{"), "tester"); !errors.Is(err, ErrAssertion) {
		t.Fatalf("garbage attestation: %v", err)
	}
	if _, err := h.m.FinishRegistration(sid, a.attest(t, challengeOf(t, creation)), "tester"); !errors.Is(err, ErrBadCode) {
		t.Fatalf("reused registration session: %v", err)
	}
	creation, sid, err = h.m.BeginRegistration(h.currentCode(), "x")
	if err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(registrationTTL + time.Second)
	if _, err := h.m.FinishRegistration(sid, a.attest(t, challengeOf(t, creation)), "tester"); !errors.Is(err, ErrBadCode) {
		t.Fatalf("expired registration session: %v", err)
	}
	// Without an announcer there is no code, so nothing can be registered.
	m, err := New(Config{Dir: t.TempDir(), Origin: testOrigin})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.BeginRegistration("", "x"); !errors.Is(err, ErrBadCode) {
		t.Fatalf("registration without an announced code: %v", err)
	}
}

func TestRequirementRecordFailureStoresNothing(t *testing.T) {
	dir := t.TempDir()
	var code string
	m, err := New(Config{Dir: dir, Origin: testOrigin,
		Audit:    func(string, audit.Action, string, map[string]any) error { return errors.New("disk full") },
		Announce: func(c string) { code = c }})
	if err != nil {
		t.Fatal(err)
	}
	a := newAuthenticator(t)
	creation, sid, err := m.BeginRegistration(code, "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.FinishRegistration(sid, a.attest(t, challengeOf(t, creation)), "tester"); err == nil || !strings.Contains(err.Error(), "requirement") {
		t.Fatalf("FinishRegistration = %v, want the requirement record error", err)
	}
	if m.Count() != 0 || Count(dir) != 0 {
		t.Fatal("a passkey was stored without the requirement record")
	}
}

func TestDeleteAndRequirementRemoval(t *testing.T) {
	h := newHarness(t)
	a, b := newAuthenticator(t), newAuthenticator(t)
	h.mustRegister(a, "A")
	h.mustRegister(b, "B")
	if err := h.m.Delete("nope", "tester"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete unknown: %v", err)
	}
	if err := h.m.Delete(b64u(b.credID), "tester"); err != nil {
		t.Fatal(err)
	}
	if r, _ := RequirementFromLog(h.log); !r.Required {
		t.Fatal("the requirement was lifted while a passkey remains")
	}
	if err := h.m.Delete(b64u(a.credID), "tester"); err != nil {
		t.Fatal(err)
	}
	r, err := RequirementFromLog(h.log)
	if err != nil || r.Required || !r.Removed {
		t.Fatalf("requirement after the last delete = %+v, %v", r, err)
	}
	if need, err := h.m.Gate(); need || err != nil {
		t.Fatalf("Gate = %v, %v", need, err)
	}
	if _, _, err := h.m.BeginAssertion(approveP1); !errors.Is(err, ErrNoPasskeys) {
		t.Fatalf("BeginAssertion with none: %v", err)
	}
	// Registering again sets the requirement again.
	h.mustRegister(newAuthenticator(t), "C")
	if r, _ := RequirementFromLog(h.log); !r.Required || r.Removed {
		t.Fatalf("requirement after registering again = %+v", r)
	}
}

func TestGateWithTheStoreDeleted(t *testing.T) {
	h := newHarness(t)
	h.mustRegister(newAuthenticator(t), "A")
	if need, err := h.m.Gate(); !need || err != nil {
		t.Fatalf("Gate with a passkey = %v, %v", need, err)
	}
	if n, err := Check(h.dir, h.log); n != 1 || err != nil {
		t.Fatalf("Check = %d, %v", n, err)
	}
	if err := os.Remove(filepath.Join(h.dir, FileName)); err != nil {
		t.Fatal(err)
	}
	h2 := newHarnessAt(t, h.dir)
	need, err := h2.m.Gate()
	var missing *MissingError
	if !need || !errors.As(err, &missing) {
		t.Fatalf("Gate without the store = %v, %v", need, err)
	}
	msg := err.Error()
	today := h.clock.Now().UTC().Format("2006-01-02")
	if !strings.Contains(msg, "Passkeys are required for protected environments (registered on "+today+")") ||
		!strings.Contains(msg, "is missing") || !strings.Contains(msg, "Restore it") {
		t.Fatalf("message = %q", msg)
	}
	if _, err := Check(h.dir, h.log); !errors.As(err, &missing) {
		t.Fatalf("Check without the store = %v", err)
	}
	if (&MissingError{Path: "p"}).Error() == "" || !strings.Contains((&MissingError{Path: "p"}).Error(), "registered earlier") {
		t.Fatal("message without a date")
	}
}

func TestCorruptStoreFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if Count(dir) != 1 {
		t.Fatal("a corrupt store must count as one passkey")
	}
	if _, err := List(dir); err == nil {
		t.Fatal("List of a corrupt store")
	}
	if _, err := New(Config{Dir: dir, Origin: testOrigin}); err == nil {
		t.Fatal("New loaded a corrupt store")
	}
	l, _ := audit.Open(dir)
	if _, err := Check(dir, l); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("Check of a corrupt store = %v", err)
	}
	// A store that is a directory cannot be read.
	dir2 := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir2, FileName), 0o700); err != nil {
		t.Fatal(err)
	}
	if Count(dir2) != 1 {
		t.Fatal("an unreadable store must count as one passkey")
	}
	if _, err := Check(dir2, nil); err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Fatalf("Check of an unreadable store = %v", err)
	}
	if _, err := New(Config{Dir: dir2, Origin: testOrigin}); err == nil {
		t.Fatal("New loaded an unreadable store")
	}
}

func TestAuditLogThatDoesNotVerifyFailsClosed(t *testing.T) {
	h := newHarness(t)
	a := newAuthenticator(t)
	h.mustRegister(a, "A")
	path := h.log.Path()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		// Cut in the middle of the last line.
		"truncated": raw[:len(raw)-25],
		// An edited entry.
		"edited": []byte(strings.Replace(string(raw), `"actor":"tester"`, `"actor":"other"`, 1)),
		// The requirement entry removed: the next entry no longer links.
		"line removed": []byte(strings.SplitAfterN(string(raw), "\n", 2)[1]),
	}
	for name, content := range cases {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := RequirementFromLog(h.log); !errors.Is(err, ErrAuditUnverified) {
			t.Errorf("%s: RequirementFromLog = %v", name, err)
		}
		if _, err := Check(h.dir, h.log); !errors.Is(err, ErrAuditUnverified) {
			t.Errorf("%s: Check = %v", name, err)
		}
		if need, err := h.m.Gate(); !need || !errors.Is(err, ErrAuditUnverified) {
			t.Errorf("%s: Gate = %v, %v", name, need, err)
		}
	}
	// A log that cannot be opened at all fails closed too.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := RequirementFromLog(h.log); !errors.Is(err, ErrAuditUnverified) {
		t.Errorf("unreadable log: %v", err)
	}
}

func TestRequirementFromTheWriteKey(t *testing.T) {
	dir := t.TempDir()
	l, _ := audit.Open(dir)
	if r, err := RecordedRequirement(dir, l); err != nil || r.Required {
		t.Fatalf("empty state = %+v, %v", r, err)
	}
	if r, err := RequirementFromLog(nil); err != nil || r.Required {
		t.Fatalf("no log = %+v, %v", r, err)
	}
	f, err := writekey.SealRecording("test-key", []byte("passphrase"), "2026-01-02T03:04:05Z")
	if err != nil {
		t.Fatal(err)
	}
	if err := writekey.Save(dir, f); err != nil {
		t.Fatal(err)
	}
	r, err := RecordedRequirement(dir, l)
	if err != nil || !r.Required || r.Since.Format("2006-01-02") != "2026-01-02" {
		t.Fatalf("requirement from the write key = %+v, %v", r, err)
	}
	if _, err := Check(dir, l); err == nil || !strings.Contains(err.Error(), "registered on 2026-01-02") {
		t.Fatalf("Check = %v", err)
	}
	// An unparsable time still requires a passkey.
	if !parseTime("not a time").IsZero() {
		t.Fatal("parseTime")
	}
}

func TestGateWithoutARequirementSource(t *testing.T) {
	m, err := New(Config{Dir: t.TempDir(), Origin: testOrigin})
	if err != nil {
		t.Fatal(err)
	}
	if need, err := m.Gate(); need || err != nil {
		t.Fatalf("Gate = %v, %v", need, err)
	}
	if err := m.Record("x", audit.ActionPasskeyUse, "", nil); err != nil {
		t.Fatal("Record without an audit function must be a no-op")
	}
}

func TestOriginMustBeLocalhost(t *testing.T) {
	for _, o := range []string{"http://127.0.0.1:8787", "https://localhost:8787", "http://example.com", "://bad"} {
		if _, err := New(Config{Dir: t.TempDir(), Origin: o}); err == nil {
			t.Errorf("origin %q accepted", o)
		}
	}
}

func TestPendingLimits(t *testing.T) {
	h := newHarness(t)
	h.mustRegister(newAuthenticator(t), "A")
	for i := 0; i < maxPending; i++ {
		if _, _, err := h.m.BeginAssertion(approveP1); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := h.m.BeginAssertion(approveP1); !errors.Is(err, ErrTooMany) {
		t.Fatalf("challenge %d: %v", maxPending+1, err)
	}
	for i := 0; i < maxPending; i++ {
		if _, _, err := h.m.BeginRegistration(h.currentCode(), "x"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := h.m.BeginRegistration(h.currentCode(), "x"); !errors.Is(err, ErrTooMany) {
		t.Fatalf("registration %d: %v", maxPending+1, err)
	}
	// Once they expire there is room again.
	h.clock.Advance(registrationTTL + time.Second)
	if _, _, err := h.m.BeginAssertion(approveP1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.m.BeginRegistration(h.currentCode(), "x"); err != nil {
		t.Fatal(err)
	}
}

func TestLabels(t *testing.T) {
	long := strings.Repeat("x", 100)
	if got := cleanLabel(long, 1); len(got) != maxLabelLen {
		t.Errorf("long label length %d", len(got))
	}
	if got := cleanLabel("\x01\x7f ", 3); got != "passkey 3" {
		t.Errorf("control-only label = %q", got)
	}
	if got := cleanLabel("Work key", 1); got != "Work key" {
		t.Errorf("label = %q", got)
	}
}

func TestStoreWrittenOwnerOnly(t *testing.T) {
	h := newHarness(t)
	h.mustRegister(newAuthenticator(t), "A")
	path := filepath.Join(h.dir, FileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var d fileData
	if err := json.Unmarshal(raw, &d); err != nil || len(d.Passkeys) != 1 || len(d.UserID) != 32 {
		t.Fatalf("stored file: %v", err)
	}
	// A store that cannot be written refuses the registration.
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(filepath.Join(blocked, FileName), d); err == nil {
		t.Fatal("wrote under a regular file")
	}
	// The credential parameters requested match what is enforced.
	creation, _, err := h.m.BeginRegistration(h.currentCode(), "x")
	if err != nil {
		t.Fatal(err)
	}
	if creation.Response.AuthenticatorSelection.UserVerification != protocol.VerificationRequired ||
		creation.Response.RelyingParty.ID != RPID {
		t.Fatalf("creation options = %+v", creation.Response)
	}
}
