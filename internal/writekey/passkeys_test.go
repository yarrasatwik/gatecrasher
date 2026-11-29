package writekey

import (
	"errors"
	"testing"
)

func TestPasskeyRecordIsAuthenticated(t *testing.T) {
	dir := t.TempDir()
	if _, ok := PasskeysRequiredSince(dir); ok {
		t.Fatal("a record without a file")
	}
	const since = "2026-01-02T03:04:05Z"
	f, err := SealRecording(testKey, []byte("correct horse"), since)
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(dir, f); err != nil {
		t.Fatal(err)
	}
	if got, ok := PasskeysRequiredSince(dir); !ok || got != since {
		t.Fatalf("PasskeysRequiredSince = %q, %v", got, ok)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if key, err := Open(loaded, []byte("correct horse")); err != nil || key != testKey {
		t.Fatalf("Open = %v", err)
	}
	for _, edit := range []string{"", "2027-01-01T00:00:00Z"} {
		changed := *loaded
		changed.PasskeysRequiredSince = edit
		if _, err := Open(&changed, []byte("correct horse")); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("record changed to %q: err = %v, want ErrDecrypt", edit, err)
		}
	}
	// A key sealed without the record cannot gain one either.
	plain, _ := Seal(testKey, []byte("correct horse"))
	plain.PasskeysRequiredSince = since
	if _, err := Open(plain, []byte("correct horse")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("added record: err = %v", err)
	}
}
