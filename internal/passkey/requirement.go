package passkey

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/yarrasatwik/gatecrasher/internal/audit"
	"github.com/yarrasatwik/gatecrasher/internal/writekey"
)

// Requirement is the durable record that protected environments need a
// passkey. It is kept outside passkeys.json, so deleting that file does not
// lift it: in the hash-chained audit log (a passkey-required or
// passkey-register entry sets it, passkey-requirement-removed clears it) and,
// when an encrypted write key exists, in that file's authenticated data.
type Requirement struct {
	// Required is true while protected changes need a passkey assertion.
	Required bool
	// Since is when the requirement was recorded (the first registration).
	Since time.Time
	// Removed is true when the latest record is an explicit removal of the
	// last passkey through the web UI.
	Removed bool
}

// ErrAuditUnverified is returned when the audit log does not verify, so the
// requirement cannot be read from it. Protected changes are then refused.
var ErrAuditUnverified = errors.New("the audit log does not verify, so whether protected environments need a passkey cannot be established; protected changes are refused until it is restored (gatecrasher audit-log shows where the chain breaks)")

// MissingError is returned when the requirement is recorded but no passkey
// can be loaded.
type MissingError struct {
	Since time.Time
	Path  string
}

func (e *MissingError) Error() string {
	when := "earlier"
	if !e.Since.IsZero() {
		when = "on " + e.Since.UTC().Format("2006-01-02")
	}
	return fmt.Sprintf("Passkeys are required for protected environments (registered %s), but the passkey store %s is missing or empty. "+
		"Restore it from a backup, or register a new passkey at /passkeys in gatecrasher serve with the one-time code it prints. Nothing was changed.",
		when, e.Path)
}

// RequirementFromLog reads the requirement from the audit log. The chain is
// verified first; a log that does not verify returns ErrAuditUnverified.
func RequirementFromLog(l *audit.Log) (Requirement, error) {
	var r Requirement
	if l == nil {
		return r, nil
	}
	ok, at, err := l.Verify()
	if err != nil {
		return r, fmt.Errorf("%w: %v", ErrAuditUnverified, err)
	}
	if !ok {
		return r, fmt.Errorf("%w (first bad entry at line %d of %s)", ErrAuditUnverified, at, l.Path())
	}
	entries, err := l.Entries()
	if err != nil {
		return r, fmt.Errorf("%w: %v", ErrAuditUnverified, err)
	}
	for _, e := range entries {
		switch e.Action {
		case audit.ActionPasskeyRequired, audit.ActionPasskeyRegister:
			if !r.Required {
				r.Required, r.Since = true, parseTime(e.Time)
			}
			r.Removed = false
		case audit.ActionPasskeyRequirementRemoved:
			r = Requirement{Removed: true}
		}
	}
	return r, nil
}

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// RecordedRequirement combines the audit log record with the one kept in
// the encrypted write key of dir, if any: either one makes the requirement
// hold.
func RecordedRequirement(dir string, l *audit.Log) (Requirement, error) {
	r, err := RequirementFromLog(l)
	if err != nil {
		return r, err
	}
	if since, ok := writekey.PasskeysRequiredSince(dir); ok && !r.Required {
		r = Requirement{Required: true, Since: parseTime(since)}
	}
	return r, nil
}

// Check decides how a protected change may be approved, applied or rolled
// back from the state directory dir. It returns the number of registered
// passkeys (a positive number means an assertion is needed), or an error
// when the change must be refused outright: the passkey store cannot be
// read, the audit log does not verify, or a passkey is required but none
// can be loaded.
func Check(dir string, l *audit.Log) (int, error) {
	n, err := countStrict(dir)
	if err != nil {
		return 0, err
	}
	r, err := RecordedRequirement(dir, l)
	if err != nil {
		return n, err
	}
	if n > 0 {
		return n, nil
	}
	if r.Required {
		return 0, &MissingError{Since: r.Since, Path: filepath.Join(dir, FileName)}
	}
	return 0, nil
}

// countStrict counts the registered passkeys; a store that exists but
// cannot be read or parsed is an error (fail closed).
func countStrict(dir string) (int, error) {
	path := filepath.Join(dir, FileName)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("the passkey store %s cannot be read (%v); protected changes are refused until it is restored", path, err)
	}
	var d fileData
	if err := json.Unmarshal(raw, &d); err != nil {
		return 0, fmt.Errorf("the passkey store %s is corrupt (%v); protected changes are refused until it is restored", path, err)
	}
	return len(d.Passkeys), nil
}

// Gate reports whether a protected change needs a passkey assertion now.
// It returns an error when the change must be refused outright: the
// requirement cannot be established (the audit log does not verify), or a
// passkey is required (see Config.Required) but none is loaded.
func (m *Manager) Gate() (bool, error) {
	n := m.Count()
	if m.cfg.Required == nil {
		return n > 0, nil
	}
	r, err := m.cfg.Required()
	if err != nil {
		return true, err
	}
	if n > 0 {
		return true, nil
	}
	if r.Required {
		return true, &MissingError{Since: r.Since, Path: m.path}
	}
	return false, nil
}
