package server

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/yarrasatwik/gatecrasher/internal/audit"
	"github.com/yarrasatwik/gatecrasher/internal/model"
	"github.com/yarrasatwik/gatecrasher/internal/passkey"
	"github.com/yarrasatwik/gatecrasher/internal/redact"
)

// Form fields carrying a passkey assertion with an approve, apply or
// rollback request.
const (
	challengeField = "challenge_id"
	assertionField = "assertion"
)

// passkeyRequired reports whether protected-environment changes need a
// passkey assertion: passkeys are enabled and one is registered, or the
// durable requirement is recorded (then the change is refused by passkeyGate
// until a passkey is available).
func (s *Server) passkeyRequired() bool {
	need, _ := s.passkeyGate()
	return need
}

// passkeyGate is passkey.Manager.Gate, or (false, nil) when passkeys are
// not enabled.
func (s *Server) passkeyGate() (bool, error) {
	if s.opts.Passkeys == nil {
		return false, nil
	}
	return s.opts.Passkeys.Gate()
}

// hasPasskeys reports whether at least one passkey is loaded.
func (s *Server) hasPasskeys() bool {
	return s.opts.Passkeys != nil && s.opts.Passkeys.Count() > 0
}

// canonicalHost sends a browser that reached the UI by IP address to the
// localhost origin the passkeys are bound to: WebAuthn cannot use an IP
// address as an RP ID. Only safe requests are redirected.
func (s *Server) canonicalHost(next http.Handler) http.Handler {
	if s.opts.Passkeys == nil {
		return next
	}
	canon, err := url.Parse(s.opts.Passkeys.Origin())
	if err != nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		safe := r.Method == http.MethodGet || r.Method == http.MethodHead
		if safe && !strings.EqualFold(r.Host, canon.Host) && (s.opts.Webhook == nil || r.URL.Path != WebhookPath) {
			name := r.Host
			if h, _, err := net.SplitHostPort(name); err == nil {
				name = h
			}
			if ip := net.ParseIP(strings.Trim(name, "[]")); ip != nil && ip.IsLoopback() {
				http.Redirect(w, r, canon.Scheme+"://"+canon.Host+r.URL.RequestURI(), http.StatusTemporaryRedirect)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type passkeysView struct {
	Enabled   bool
	Origin    string
	Passkeys  []passkey.Info
	FirstTime bool
}

func (s *Server) passkeysPage(w http.ResponseWriter, r *http.Request) {
	v := passkeysView{Enabled: s.opts.Passkeys != nil}
	if v.Enabled {
		v.Origin = s.opts.Passkeys.Origin()
		v.Passkeys = s.opts.Passkeys.Passkeys()
		v.FirstTime = len(v.Passkeys) == 0
	}
	s.render(w, r, "passkeys", http.StatusOK, pageData{Title: "Passkeys", Active: "passkeys", Body: v})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": redact.String(msg)})
}

// pkGuard is the entry check of every /passkeys JSON endpoint: passkeys
// must be enabled and the request must come from this server's own page in
// a browser. (The CSRF token and same-origin checks already ran.)
func (s *Server) pkGuard(w http.ResponseWriter, r *http.Request) bool {
	if s.opts.Passkeys == nil {
		jsonError(w, http.StatusNotFound, "passkeys are not enabled")
		return false
	}
	if !fromBrowserPage(r) {
		jsonError(w, http.StatusForbidden, browserOnlyMessage)
		return false
	}
	return true
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		jsonError(w, http.StatusBadRequest, "malformed request")
		return false
	}
	return true
}

// bindingFor builds the challenge binding for a passkey purpose. Plan
// purposes bind the plan ID, plan hash and the signed render timestamp the
// person was looking at; they are for protected plans only.
func (s *Server) bindingFor(purpose, planID, stamp, credID string) (passkey.Binding, int, string) {
	switch purpose {
	case "approve", "apply", "rollback":
		if !idPattern.MatchString(planID) {
			return passkey.Binding{}, http.StatusBadRequest, "unknown plan"
		}
		rec, err := s.be.Plan(planID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return passkey.Binding{}, http.StatusNotFound, "plan not found"
			}
			return passkey.Binding{}, http.StatusInternalServerError, "could not load the plan"
		}
		if !rec.Plan.Production {
			return passkey.Binding{}, http.StatusBadRequest, "a passkey is used for protected environments only"
		}
		if msg := s.checkStamp(rec.Plan, stamp); msg != "" {
			return passkey.Binding{}, http.StatusBadRequest, msg
		}
		return passkey.Binding{Purpose: purpose, PlanID: rec.Plan.ID, PlanHash: rec.Plan.Hash, Stamp: strings.TrimSpace(stamp)}, 0, ""
	case "add":
		return passkey.Binding{Purpose: "add"}, 0, ""
	case "delete":
		if credID == "" {
			return passkey.Binding{}, http.StatusBadRequest, "no passkey chosen"
		}
		return passkey.Binding{Purpose: "delete", Subject: credID}, 0, ""
	}
	return passkey.Binding{}, http.StatusBadRequest, "unknown purpose"
}

// checkStamp requires a render timestamp this server signed for p, neither
// from the future nor older than the approve form lifetime.
func (s *Server) checkStamp(p model.Plan, stamp string) string {
	age, ok := s.stampAge(p, stamp)
	switch {
	case !ok || age < 0:
		return "This request did not come from a plan page this server rendered. Reload the page and try again."
	case age > approveFormMaxAge:
		return "This page is out of date. Reload it, review the plan, then try again."
	}
	return ""
}

// passkeyAssertBegin starts an assertion: POST /passkeys/assert/begin.
func (s *Server) passkeyAssertBegin(w http.ResponseWriter, r *http.Request) {
	if !s.pkGuard(w, r) {
		return
	}
	var in struct {
		Purpose    string `json:"purpose"`
		PlanID     string `json:"plan_id"`
		RenderedAt string `json:"rendered_at"`
		CredID     string `json:"cred_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	b, status, msg := s.bindingFor(in.Purpose, in.PlanID, in.RenderedAt, in.CredID)
	if status != 0 {
		jsonError(w, status, msg)
		return
	}
	if b.PlanID != "" {
		if _, err := s.passkeyGate(); err != nil {
			jsonError(w, http.StatusConflict, err.Error())
			return
		}
	}
	assertion, id, err := s.opts.Passkeys.BeginAssertion(b)
	if err != nil {
		code := http.StatusConflict
		if errors.Is(err, passkey.ErrTooMany) {
			code = http.StatusTooManyRequests
		}
		jsonError(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"challenge_id": id, "options": assertion})
}

// verifyManagement checks an assertion for passkey management ("add",
// "delete"). It returns "" when the assertion is valid.
func (s *Server) verifyManagement(purpose, credID, challengeID string, assertion json.RawMessage) string {
	b, _, msg := s.bindingFor(purpose, "", "", credID)
	if msg != "" {
		return msg
	}
	if _, err := s.opts.Passkeys.VerifyAssertion(challengeID, b, assertion, s.opts.Operator); err != nil {
		_ = s.opts.Passkeys.Record(s.opts.Operator, audit.ActionRefuse, "", map[string]any{
			"stage": "passkey-" + purpose, "channel": "web+passkey", "reason": err.Error()})
		return err.Error()
	}
	return ""
}

// passkeyRegisterBegin starts a registration: POST /passkeys/register/begin.
// It needs the one-time code printed by `gatecrasher serve`; once a passkey
// exists it also needs an assertion from a registered one, so a script
// cannot add its own.
func (s *Server) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if !s.pkGuard(w, r) {
		return
	}
	var in struct {
		Code        string          `json:"code"`
		Label       string          `json:"label"`
		ChallengeID string          `json:"challenge_id"`
		Assertion   json.RawMessage `json:"assertion"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if s.hasPasskeys() {
		if msg := s.verifyManagement("add", "", in.ChallengeID, in.Assertion); msg != "" {
			jsonError(w, http.StatusForbidden, "Adding another passkey needs one you already registered: "+msg)
			return
		}
	}
	creation, id, err := s.opts.Passkeys.BeginRegistration(in.Code, in.Label)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, passkey.ErrBadCode):
			status = http.StatusForbidden
		case errors.Is(err, passkey.ErrTooMany):
			status = http.StatusTooManyRequests
		}
		jsonError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session_id": id, "options": creation})
}

// passkeyRegisterFinish stores the new credential: POST /passkeys/register/finish.
func (s *Server) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if !s.pkGuard(w, r) {
		return
	}
	var in struct {
		SessionID  string          `json:"session_id"`
		Credential json.RawMessage `json:"credential"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	info, err := s.opts.Passkeys.FinishRegistration(in.SessionID, in.Credential, s.opts.Operator)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, passkey.ErrBadCode) {
			status = http.StatusForbidden
		}
		jsonError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "label": info.Label, "id_prefix": info.IDPrefix})
}

// passkeyDelete removes a passkey: POST /passkeys/delete. It needs an
// assertion bound to this deletion.
func (s *Server) passkeyDelete(w http.ResponseWriter, r *http.Request) {
	if !s.pkGuard(w, r) {
		return
	}
	var in struct {
		CredID      string          `json:"cred_id"`
		ChallengeID string          `json:"challenge_id"`
		Assertion   json.RawMessage `json:"assertion"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if msg := s.verifyManagement("delete", in.CredID, in.ChallengeID, in.Assertion); msg != "" {
		jsonError(w, http.StatusForbidden, msg)
		return
	}
	if err := s.opts.Passkeys.Delete(in.CredID, s.opts.Operator); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, passkey.ErrNotFound) {
			status = http.StatusNotFound
		}
		jsonError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// checkPasskey verifies the assertion that must accompany approve, apply
// and rollback of a protected plan once a passkey is registered. It returns
// the credential used, or a user-facing message.
func (s *Server) checkPasskey(r *http.Request, action string, rec *model.PlanRecord) (passkey.Info, string) {
	if _, err := s.passkeyGate(); err != nil {
		_ = s.opts.Passkeys.Record(s.opts.Operator, audit.ActionRefuse, rec.Plan.ID, map[string]any{
			"stage": action, "channel": "web+passkey", "reason": err.Error()})
		return passkey.Info{}, redact.String(err.Error())
	}
	stamp := strings.TrimSpace(r.PostFormValue(stampField))
	id, assertion := strings.TrimSpace(r.PostFormValue(challengeField)), strings.TrimSpace(r.PostFormValue(assertionField))
	refuse := func(reason, msg string) (passkey.Info, string) {
		_ = s.opts.Passkeys.Record(s.opts.Operator, audit.ActionRefuse, rec.Plan.ID, map[string]any{
			"stage": action, "channel": "web+passkey", "reason": reason})
		return passkey.Info{}, msg
	}
	if id == "" || assertion == "" {
		return refuse("no passkey assertion", "A passkey is registered, so a Production change needs it. Use the passkey button; your device will ask for your PIN or fingerprint.")
	}
	if msg := s.checkStamp(rec.Plan, stamp); msg != "" {
		return refuse("bad render timestamp", msg)
	}
	b := passkey.Binding{Purpose: action, PlanID: rec.Plan.ID, PlanHash: rec.Plan.Hash, Stamp: stamp}
	info, err := s.opts.Passkeys.VerifyAssertion(id, b, json.RawMessage(assertion), s.opts.Operator)
	if err != nil {
		return refuse(err.Error(), "The passkey check failed: "+redact.String(err.Error())+". Nothing was changed; try again.")
	}
	return info, ""
}
