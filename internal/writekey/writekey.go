// Package writekey stores the Flagsmith write key encrypted at rest.
//
// The key is sealed with AES-256-GCM under a key derived from a passphrase
// with scrypt (N=2^15, r=8, p=1, random 16-byte salt). Only a person who
// knows the passphrase can unlock it. Nothing here logs or returns the key
// or the passphrase in an error.
package writekey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/scrypt"
)

// FileName is the encrypted key's name inside the state directory.
const FileName = "writekey.enc"

const (
	// Version is the file format version.
	Version = 1
	// KDFName names the key derivation function.
	KDFName = "scrypt"

	scryptN   = 1 << 15
	scryptR   = 8
	scryptP   = 1
	saltLen   = 16
	nonceLen  = 12
	keyLen    = 32
	maxScrypt = 1 << 20 // upper bound on N accepted from a file
)

// ErrDecrypt is returned for a wrong passphrase or a modified file; AES-GCM
// cannot tell the two apart, and neither is explained further.
var ErrDecrypt = errors.New("could not decrypt the write key: the passphrase is wrong, or the file was changed")

// KDF records the key derivation parameters.
type KDF struct {
	Name string `json:"name"`
	N    int    `json:"n"`
	R    int    `json:"r"`
	P    int    `json:"p"`
}

// File is the on-disk JSON form. Byte fields are base64 in JSON.
type File struct {
	Version    int    `json:"version"`
	KDF        KDF    `json:"kdf"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
	// PasskeysRequiredSince, when set, records (RFC 3339) that protected
	// environments need a passkey since that time. It is bound into the
	// AES-GCM additional data, so removing or changing it makes the key
	// impossible to unlock.
	PasskeysRequiredSince string `json:"passkeys_required_since,omitempty"`
}

// Path is where the encrypted key lives for a state directory.
func Path(stateDir string) string { return filepath.Join(stateDir, FileName) }

// Exists reports whether an encrypted write key is stored in stateDir.
func Exists(stateDir string) bool {
	fi, err := os.Stat(Path(stateDir))
	return err == nil && fi.Mode().IsRegular()
}

// aad binds the format version and KDF parameters to the ciphertext so they
// cannot be altered without failing authentication.
func aad(f *File) []byte {
	s := fmt.Sprintf("gatecrasher-writekey|v%d|%s|%d|%d|%d", f.Version, f.KDF.Name, f.KDF.N, f.KDF.R, f.KDF.P)
	if f.PasskeysRequiredSince != "" {
		s += "|passkeys-required|" + f.PasskeysRequiredSince
	}
	return []byte(s)
}

func derive(passphrase, salt []byte, k KDF) ([]byte, error) {
	return scrypt.Key(passphrase, salt, k.N, k.R, k.P, keyLen)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Seal encrypts key under passphrase.
func Seal(key string, passphrase []byte) (*File, error) {
	return SealRecording(key, passphrase, "")
}

// SealRecording encrypts key under passphrase and, when passkeysSince is
// not empty, records that protected environments need a passkey since then
// (see File.PasskeysRequiredSince).
func SealRecording(key string, passphrase []byte, passkeysSince string) (*File, error) {
	if key == "" {
		return nil, errors.New("the write key is empty")
	}
	if len(passphrase) == 0 {
		return nil, errors.New("the passphrase is empty")
	}
	f := &File{Version: Version, KDF: KDF{Name: KDFName, N: scryptN, R: scryptR, P: scryptP},
		Salt: make([]byte, saltLen), Nonce: make([]byte, nonceLen), PasskeysRequiredSince: passkeysSince}
	if _, err := rand.Read(f.Salt); err != nil {
		return nil, fmt.Errorf("random salt: %w", err)
	}
	if _, err := rand.Read(f.Nonce); err != nil {
		return nil, fmt.Errorf("random nonce: %w", err)
	}
	dk, err := derive(passphrase, f.Salt, f.KDF)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	defer zero(dk)
	gcm, err := newGCM(dk)
	if err != nil {
		return nil, err
	}
	f.Ciphertext = gcm.Seal(nil, f.Nonce, []byte(key), aad(f))
	return f, nil
}

func newGCM(dk []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(dk)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// validate rejects files this version does not understand, and parameters
// that would make unlocking absurdly expensive.
func (f *File) validate() error {
	switch {
	case f.Version != Version:
		return fmt.Errorf("unsupported write key file version %d", f.Version)
	case f.KDF.Name != KDFName:
		return fmt.Errorf("unsupported key derivation %q", f.KDF.Name)
	case f.KDF.N < 2 || f.KDF.N > maxScrypt || f.KDF.N&(f.KDF.N-1) != 0 || f.KDF.R < 1 || f.KDF.R > 32 || f.KDF.P < 1 || f.KDF.P > 16:
		return errors.New("the write key file has invalid key derivation parameters")
	case len(f.Salt) < 8 || len(f.Salt) > 64:
		return errors.New("the write key file has an invalid salt")
	case len(f.Nonce) != nonceLen:
		return errors.New("the write key file has an invalid nonce")
	case len(f.Ciphertext) == 0:
		return errors.New("the write key file has no ciphertext")
	}
	return nil
}

// Open decrypts the key. A wrong passphrase or tampering returns ErrDecrypt.
func Open(f *File, passphrase []byte) (string, error) {
	if err := f.validate(); err != nil {
		return "", err
	}
	dk, err := derive(passphrase, f.Salt, f.KDF)
	if err != nil {
		return "", errors.New("could not derive the key from the passphrase")
	}
	defer zero(dk)
	gcm, err := newGCM(dk)
	if err != nil {
		return "", err
	}
	pt, err := gcm.Open(nil, f.Nonce, f.Ciphertext, aad(f))
	if err != nil {
		return "", ErrDecrypt
	}
	defer zero(pt)
	return string(pt), nil
}

// Save writes f to stateDir/writekey.enc with mode 0600, atomically.
func Save(stateDir string, f *File) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(stateDir, ".writekey-*") // created 0600
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, Path(stateDir))
}

// Load reads the encrypted key file from stateDir.
func Load(stateDir string) (*File, error) {
	b, err := os.ReadFile(Path(stateDir))
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, errors.New("the write key file is not valid JSON")
	}
	if err := f.validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

// PasskeysRequiredSince returns the passkey requirement recorded in the
// encrypted write key of stateDir, if there is one. It reads the file
// without decrypting it; the record is authenticated when the key is
// unlocked.
func PasskeysRequiredSince(stateDir string) (string, bool) {
	f, err := Load(stateDir)
	if err != nil || f.PasskeysRequiredSince == "" {
		return "", false
	}
	return f.PasskeysRequiredSince, true
}

// Remove deletes the encrypted key; a missing file is not an error.
func Remove(stateDir string) error {
	if err := os.Remove(Path(stateDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
