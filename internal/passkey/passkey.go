// Package passkey adds WebAuthn passkeys as the approval factor for protected
// environments. Credentials live in the state directory (passkeys.json,
// 0600). The package owns the ceremonies: registration is gated by a
// one-time code printed on the terminal that runs `gatecrasher serve`, and
// every assertion uses a single-use challenge bound to what is being
// approved (action, plan ID, plan hash, signed render timestamp).
package passkey

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/yarrasatwik/gatecrasher/internal/audit"
)

const (
	// FileName is the credential file inside the state directory.
	FileName = "passkeys.json"
	// RPID is the WebAuthn relying party ID. Browsers accept "localhost" as
	// a secure context; "127.0.0.1" cannot be an RP ID.
	RPID = "localhost"
	// ChallengeTTL is how long an assertion challenge stays valid.
	ChallengeTTL = 2 * time.Minute
	// registrationTTL bounds one registration ceremony.
	registrationTTL = 5 * time.Minute
	// maxCodeFailures is how many wrong registration codes burn the code.
	maxCodeFailures = 5
	// maxPending caps unanswered challenges and registration sessions.
	maxPending  = 256
	maxLabelLen = 40

	codeAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
	codeLen      = 8
)

// Errors returned by Manager.
var (
	ErrBadCode     = errors.New("that registration code is wrong, already used, or expired; use the code printed by gatecrasher serve")
	ErrNoPasskeys  = errors.New("no passkey is registered")
	ErrChallenge   = errors.New("the passkey challenge is unknown, expired, already used, or was issued for something else")
	ErrAssertion   = errors.New("the passkey assertion was not accepted")
	ErrTooMany     = errors.New("too many passkey requests are pending; wait a moment")
	ErrNotFound    = errors.New("no such passkey")
	errUserVerifed = errors.New("the authenticator did not verify the user (PIN, fingerprint or face)")
)

// Binding is what a challenge is bound to. The challenge sent to the
// authenticator is an HMAC over these fields and a random nonce, and the
// server only accepts the resulting assertion for exactly the same fields.
type Binding struct {
	// Purpose is "approve", "apply", "rollback", "add" or "delete".
	Purpose string
	// PlanID and PlanHash identify the plan (empty for passkey management).
	PlanID, PlanHash string
	// Stamp is the signed render timestamp of the page the person looked at.
	Stamp string
	// Subject is extra context, such as the credential ID being deleted.
	Subject string
}

// Info describes one registered passkey for display. It carries no secrets.
type Info struct {
	ID        string    `json:"id"`
	IDPrefix  string    `json:"id_prefix"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
	SignCount uint32    `json:"sign_count"`
}

type stored struct {
	Label      string              `json:"label"`
	CreatedAt  time.Time           `json:"created_at"`
	Credential webauthn.Credential `json:"credential"`
}

type fileData struct {
	UserID   []byte   `json:"user_id"`
	Passkeys []stored `json:"passkeys"`
}

// Config configures a Manager.
type Config struct {
	// Dir is the state directory holding passkeys.json.
	Dir string
	// Origin is the exact browser origin of the UI, for example
	// "http://localhost:8787". Its host must be localhost.
	Origin string
	// Now is the clock; defaults to time.Now.
	Now func() time.Time
	// Audit records an entry in the audit log. Optional.
	Audit func(actor string, action audit.Action, subject string, details map[string]any) error
	// Announce shows a new registration code to the person at the terminal.
	// Without it no code can be known and no passkey can be registered.
	Announce func(code string)
	// Required reads the durable passkey requirement (normally
	// RecordedRequirement). Optional; without it Gate only counts the
	// passkeys in memory.
	Required func() (Requirement, error)
}

type pendingChallenge struct {
	session webauthn.SessionData
	bind    Binding
	expires time.Time
}

type pendingReg struct {
	session webauthn.SessionData
	label   string
	codeGen int
	expires time.Time
}

// Manager holds the registered passkeys and the in-flight ceremonies.
type Manager struct {
	cfg  Config
	wa   *webauthn.WebAuthn
	key  []byte
	path string

	mu         sync.Mutex
	data       fileData
	challenges map[string]pendingChallenge
	regs       map[string]pendingReg
	code       string
	codeGen    int
	failures   int
}

// New loads (or starts) the passkey store and prepares a registration code.
func New(cfg Config) (*Manager, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Scheme != "http" || u.Hostname() != RPID {
		return nil, fmt.Errorf("passkey origin %q must be http://%s[:port]", cfg.Origin, RPID)
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  RPID,
		RPDisplayName:         "Gatecrasher",
		RPOrigins:             []string{cfg.Origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ChallengeTTL, TimeoutUVD: ChallengeTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: registrationTTL, TimeoutUVD: registrationTTL},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("passkey: %w", err)
	}
	m := &Manager{cfg: cfg, wa: wa, key: make([]byte, 32), path: filepath.Join(cfg.Dir, FileName),
		challenges: map[string]pendingChallenge{}, regs: map[string]pendingReg{}}
	if _, err := rand.Read(m.key); err != nil {
		return nil, fmt.Errorf("passkey: no entropy: %w", err)
	}
	if m.data, err = readFile(m.path); err != nil {
		return nil, err
	}
	if len(m.data.UserID) == 0 {
		m.data.UserID = make([]byte, 32)
		if _, err := rand.Read(m.data.UserID); err != nil {
			return nil, fmt.Errorf("passkey: no entropy: %w", err)
		}
	}
	m.rotateCodeLocked()
	return m, nil
}

func readFile(path string) (fileData, error) {
	var d fileData
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return d, fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return d, fmt.Errorf("parse %s: %w", path, err)
	}
	return d, nil
}

// List reads the registered passkeys of a state directory without starting
// a Manager. It is what the read-only CLI uses.
func List(dir string) ([]Info, error) {
	d, err := readFile(filepath.Join(dir, FileName))
	if err != nil {
		return nil, err
	}
	return infos(d), nil
}

// Count returns how many passkeys are registered in a state directory. A
// file that cannot be read counts as one: a protected approval must not
// become easier because the store is unreadable.
func Count(dir string) int {
	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		return 1
	}
	var d fileData
	if json.Unmarshal(raw, &d) != nil {
		return 1
	}
	return len(d.Passkeys)
}

func infos(d fileData) []Info {
	out := make([]Info, 0, len(d.Passkeys))
	for _, p := range d.Passkeys {
		out = append(out, infoOf(p))
	}
	return out
}

func infoOf(p stored) Info {
	id := base64.RawURLEncoding.EncodeToString(p.Credential.ID)
	prefix := id
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	return Info{ID: id, IDPrefix: prefix, Label: p.Label, CreatedAt: p.CreatedAt, SignCount: p.Credential.Authenticator.SignCount}
}

// Origin is the browser origin the passkeys are bound to.
func (m *Manager) Origin() string { return m.cfg.Origin }

// Count is the number of registered passkeys.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.data.Passkeys)
}

// Passkeys lists the registered passkeys.
func (m *Manager) Passkeys() []Info {
	m.mu.Lock()
	defer m.mu.Unlock()
	return infos(m.data)
}

// Record writes an audit entry; failures are returned to the caller.
func (m *Manager) Record(actor string, action audit.Action, subject string, details map[string]any) error {
	if m.cfg.Audit == nil {
		return nil
	}
	return m.cfg.Audit(actor, action, subject, details)
}

// user adapts the store to webauthn.User. There is one account: the person
// at this machine.
type user struct{ d fileData }

func (u user) WebAuthnID() []byte          { return u.d.UserID }
func (u user) WebAuthnName() string        { return "gatecrasher" }
func (u user) WebAuthnDisplayName() string { return "Gatecrasher approver" }
func (u user) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(u.d.Passkeys))
	for _, p := range u.d.Passkeys {
		out = append(out, p.Credential)
	}
	return out
}

// ---- registration code ----

func (m *Manager) rotateCodeLocked() {
	b := make([]byte, codeLen)
	if _, err := rand.Read(b); err != nil {
		m.code = "" // no code can be accepted without entropy
		return
	}
	var sb strings.Builder
	for i, c := range b {
		if i == codeLen/2 {
			sb.WriteByte('-')
		}
		sb.WriteByte(codeAlphabet[int(c)%len(codeAlphabet)])
	}
	m.code = sb.String()
	m.codeGen++
	m.failures = 0
	if m.cfg.Announce != nil {
		m.cfg.Announce(m.code)
	}
}

func normalizeCode(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	return strings.NewReplacer("-", "", " ", "").Replace(s)
}

// checkCodeLocked compares in constant time. Wrong guesses are counted and
// burn the code after maxCodeFailures, issuing a fresh one on the terminal.
func (m *Manager) checkCodeLocked(code string) bool {
	if m.code == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(normalizeCode(code)), []byte(normalizeCode(m.code))) == 1 {
		return true
	}
	m.failures++
	if m.failures >= maxCodeFailures {
		m.rotateCodeLocked()
	}
	return false
}

// ---- registration ----

// BeginRegistration checks the one-time code and starts a registration
// ceremony (user verification required, resident key preferred). The code
// is not consumed until the credential is stored.
func (m *Manager) BeginRegistration(code, label string) (*protocol.CredentialCreation, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gcLocked()
	if !m.checkCodeLocked(code) {
		return nil, "", ErrBadCode
	}
	if len(m.regs) >= maxPending {
		return nil, "", ErrTooMany
	}
	u := user{m.data}
	var exclude []protocol.CredentialDescriptor
	for _, c := range u.WebAuthnCredentials() {
		exclude = append(exclude, c.Descriptor())
	}
	creation, session, err := m.wa.BeginRegistration(u, webauthn.WithExclusions(exclude))
	if err != nil {
		return nil, "", err
	}
	id := newID()
	m.regs[id] = pendingReg{session: *session, label: cleanLabel(label, len(m.data.Passkeys)+1),
		codeGen: m.codeGen, expires: m.cfg.Now().Add(registrationTTL)}
	return creation, id, nil
}

// FinishRegistration verifies the attestation, stores the credential and
// consumes the code (a fresh one is announced on the terminal).
func (m *Manager) FinishRegistration(sessionID string, body []byte, actor string) (Info, error) {
	m.mu.Lock()
	reg, ok := m.regs[sessionID]
	delete(m.regs, sessionID) // single use, even when verification fails
	if !ok || m.cfg.Now().After(reg.expires) || reg.codeGen != m.codeGen {
		m.mu.Unlock()
		return Info{}, ErrBadCode
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		m.mu.Unlock()
		return Info{}, fmt.Errorf("%w: %v", ErrAssertion, err)
	}
	cred, err := m.wa.CreateCredential(user{m.data}, reg.session, parsed)
	if err != nil {
		m.mu.Unlock()
		return Info{}, fmt.Errorf("%w: %v", ErrAssertion, err)
	}
	if !parsed.Response.AttestationObject.AuthData.Flags.HasUserVerified() {
		m.mu.Unlock()
		return Info{}, errUserVerifed
	}
	entry := stored{Label: reg.label, CreatedAt: m.cfg.Now().UTC(), Credential: *cred}
	if len(m.data.Passkeys) == 0 {
		// The requirement is recorded before the credential is stored, so
		// it holds even if passkeys.json is later deleted. Without the
		// record nothing is stored.
		if err := m.Record(actor, audit.ActionPasskeyRequired, "", map[string]any{
			"passkey": entry.Label, "passkey_id": infoOf(entry).IDPrefix}); err != nil {
			m.mu.Unlock()
			return Info{}, fmt.Errorf("could not record the passkey requirement in the audit log, so the passkey was not stored: %w", err)
		}
	}
	next := m.data
	next.Passkeys = append(append([]stored(nil), m.data.Passkeys...), entry)
	if err := writeFile(m.path, next); err != nil {
		m.mu.Unlock()
		return Info{}, err
	}
	m.data = next
	info := infoOf(entry)
	m.rotateCodeLocked() // single use: the next registration needs a new code
	m.mu.Unlock()
	_ = m.Record(actor, audit.ActionPasskeyRegister, "", map[string]any{
		"passkey": info.Label, "passkey_id": info.IDPrefix, "total": len(next.Passkeys)})
	return info, nil
}

// Delete removes a passkey. The caller must already have verified an
// assertion bound to the "delete" purpose for this credential. Removing the
// last passkey also records passkey-requirement-removed in the audit log;
// if that record cannot be written, the requirement stays and an error is
// returned.
func (m *Manager) Delete(id, actor string) error {
	m.mu.Lock()
	var kept []stored
	var gone *stored
	for i := range m.data.Passkeys {
		p := m.data.Passkeys[i]
		if infoOf(p).ID == id {
			gone = &p
			continue
		}
		kept = append(kept, p)
	}
	if gone == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	next := m.data
	next.Passkeys = kept
	if err := writeFile(m.path, next); err != nil {
		m.mu.Unlock()
		return err
	}
	m.data = next
	m.mu.Unlock()
	gi := infoOf(*gone)
	_ = m.Record(actor, audit.ActionPasskeyDelete, "", map[string]any{
		"passkey": gi.Label, "passkey_id": gi.IDPrefix, "remaining": len(kept)})
	if len(kept) == 0 {
		if err := m.Record(actor, audit.ActionPasskeyRequirementRemoved, "", map[string]any{
			"passkey": gi.Label, "passkey_id": gi.IDPrefix}); err != nil {
			return fmt.Errorf("the passkey was removed, but the removal of the passkey requirement could not be recorded, so protected changes stay refused until a passkey is registered: %w", err)
		}
	}
	return nil
}

// ---- assertions ----

func (m *Manager) challengeFor(nonce []byte, b Binding) []byte {
	h := hmac.New(sha256.New, m.key)
	for _, part := range [][]byte{nonce, []byte(b.Purpose), []byte(b.PlanID), []byte(b.PlanHash), []byte(b.Stamp), []byte(b.Subject)} {
		h.Write(part)
		h.Write([]byte{0})
	}
	return h.Sum(nil)
}

// BeginAssertion issues a single-use challenge, valid for ChallengeTTL,
// that is bound to b. It returns the request options for
// navigator.credentials.get and the challenge ID the caller must send back.
func (m *Manager) BeginAssertion(b Binding) (*protocol.CredentialAssertion, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gcLocked()
	if len(m.data.Passkeys) == 0 {
		return nil, "", ErrNoPasskeys
	}
	if len(m.challenges) >= maxPending {
		return nil, "", ErrTooMany
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", err
	}
	assertion, session, err := m.wa.BeginLogin(user{m.data},
		webauthn.WithChallenge(m.challengeFor(nonce, b)),
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", err
	}
	id := hex.EncodeToString(nonce)
	m.challenges[id] = pendingChallenge{session: *session, bind: b, expires: m.cfg.Now().Add(ChallengeTTL)}
	return assertion, id, nil
}

// VerifyAssertion checks an assertion against the challenge issued for
// want. The challenge is consumed whether or not the check passes, so it can
// never be replayed. It verifies the signature, RP ID hash, origin, the
// challenge, the user-verified flag and the sign count (a counter that does
// not increase is refused as a possible clone), then records the new count.
func (m *Manager) VerifyAssertion(challengeID string, want Binding, body []byte, actor string) (Info, error) {
	m.mu.Lock()
	ch, ok := m.challenges[challengeID]
	delete(m.challenges, challengeID)
	if !ok || m.cfg.Now().After(ch.expires) || ch.bind != want {
		m.mu.Unlock()
		return Info{}, ErrChallenge
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		m.mu.Unlock()
		return Info{}, fmt.Errorf("%w: %v", ErrAssertion, err)
	}
	cred, err := m.wa.ValidateLogin(user{m.data}, ch.session, parsed)
	if err != nil {
		m.mu.Unlock()
		return Info{}, fmt.Errorf("%w: %v", ErrAssertion, err)
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		m.mu.Unlock()
		return Info{}, errUserVerifed
	}
	if cred.Authenticator.CloneWarning {
		m.mu.Unlock()
		return Info{}, fmt.Errorf("%w: the signature counter did not increase, so this authenticator may be a clone", ErrAssertion)
	}
	next := m.data
	next.Passkeys = append([]stored(nil), m.data.Passkeys...)
	var info Info
	for i := range next.Passkeys {
		if bytes.Equal(next.Passkeys[i].Credential.ID, cred.ID) {
			next.Passkeys[i].Credential = *cred
			info = infoOf(next.Passkeys[i])
		}
	}
	if info.ID == "" {
		m.mu.Unlock()
		return Info{}, ErrAssertion
	}
	if err := writeFile(m.path, next); err != nil {
		m.mu.Unlock()
		return Info{}, err
	}
	m.data = next
	m.mu.Unlock()
	_ = m.Record(actor, audit.ActionPasskeyUse, want.PlanID, map[string]any{
		"purpose": want.Purpose, "plan_hash": want.PlanHash, "passkey": info.Label, "passkey_id": info.IDPrefix,
		"sign_count": info.SignCount})
	return info, nil
}

func (m *Manager) gcLocked() {
	now := m.cfg.Now()
	for k, c := range m.challenges {
		if now.After(c.expires) {
			delete(m.challenges, k)
		}
	}
	for k, r := range m.regs {
		if now.After(r.expires) {
			delete(m.regs, k)
		}
	}
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("passkey: no entropy: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// cleanLabel keeps a label short, printable and non-empty.
func cleanLabel(s string, n int) string {
	var sb strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r >= 0x20 && r != 0x7f && sb.Len() < maxLabelLen {
			sb.WriteRune(r)
		}
	}
	if out := strings.TrimSpace(sb.String()); out != "" {
		return out
	}
	return fmt.Sprintf("passkey %d", n)
}

// writeFile replaces the credential file atomically with mode 0600.
func writeFile(path string, d fileData) error {
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".passkeys-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
