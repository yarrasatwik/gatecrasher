package writekey

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
)

const testKey = "writekey.abcdefghijklmnopqrstuvwxyz012345"

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	f, err := Seal(testKey, []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(dir, f); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(Path(dir))
	if bytes.Contains(raw, []byte(testKey)) {
		t.Fatal("the key is in the file in plain text")
	}
	var shape map[string]any
	if err := json.Unmarshal(raw, &shape); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"version", "kdf", "salt", "nonce", "ciphertext"} {
		if _, ok := shape[k]; !ok {
			t.Errorf("file lacks %q", k)
		}
	}
	g, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if g.KDF.N != 1<<15 || g.KDF.R != 8 || g.KDF.P != 1 || len(g.Salt) != 16 {
		t.Fatalf("kdf params = %+v salt %d", g.KDF, len(g.Salt))
	}
	got, err := Open(g, []byte("correct horse"))
	if err != nil || got != testKey {
		t.Fatalf("round trip: %q, %v", got, err)
	}
}

func TestWrongPassphraseFailsClearly(t *testing.T) {
	f, err := Seal(testKey, []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(f, []byte("battery staple"))
	if !errors.Is(err, ErrDecrypt) || got != "" {
		t.Fatalf("got %q, %v", got, err)
	}
	if !strings.Contains(err.Error(), "passphrase is wrong") || strings.Contains(err.Error(), testKey) {
		t.Fatalf("unclear or leaky error: %v", err)
	}
}

func TestTamperingFails(t *testing.T) {
	for name, mutate := range map[string]func(*File){
		"ciphertext": func(f *File) { f.Ciphertext[0] ^= 1 },
		"nonce":      func(f *File) { f.Nonce[0] ^= 1 },
		"salt":       func(f *File) { f.Salt[0] ^= 1 },
		"kdf params": func(f *File) { f.KDF.R = 9 },
	} {
		f, err := Seal(testKey, []byte("correct horse"))
		if err != nil {
			t.Fatal(err)
		}
		mutate(f)
		if _, err := Open(f, []byte("correct horse")); err == nil {
			t.Errorf("tampered %s was accepted", name)
		}
	}
}

func TestEachSealIsDifferent(t *testing.T) {
	a, _ := Seal(testKey, []byte("pp-pp-pp-pp"))
	b, _ := Seal(testKey, []byte("pp-pp-pp-pp"))
	if bytes.Equal(a.Salt, b.Salt) || bytes.Equal(a.Nonce, b.Nonce) || bytes.Equal(a.Ciphertext, b.Ciphertext) {
		t.Fatal("salt, nonce and ciphertext must be random per seal")
	}
}

func TestRejectsAbsurdParameters(t *testing.T) {
	f, _ := Seal(testKey, []byte("pp-pp-pp-pp"))
	f.KDF.N = 1 << 30
	if _, err := Open(f, []byte("pp-pp-pp-pp")); err == nil {
		t.Fatal("a huge scrypt N must be refused before deriving")
	}
}

func TestFileModeIs0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not enforced on Windows")
	}
	dir := t.TempDir()
	f, _ := Seal(testKey, []byte("pp-pp-pp-pp"))
	if err := Save(dir, f); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(Path(dir))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
}

func TestExistsAndRemove(t *testing.T) {
	dir := t.TempDir()
	if Exists(dir) {
		t.Fatal("nothing stored yet")
	}
	f, _ := Seal(testKey, []byte("pp-pp-pp-pp"))
	if err := Save(dir, f); err != nil {
		t.Fatal(err)
	}
	if !Exists(dir) {
		t.Fatal("should exist")
	}
	if err := Remove(dir); err != nil || Exists(dir) {
		t.Fatalf("remove: %v", err)
	}
	if err := Remove(dir); err != nil {
		t.Fatalf("removing twice: %v", err)
	}
}

func TestSealRefusesEmpty(t *testing.T) {
	if _, err := Seal("", []byte("x")); err == nil {
		t.Fatal("empty key")
	}
	if _, err := Seal(testKey, nil); err == nil {
		t.Fatal("empty passphrase")
	}
}
