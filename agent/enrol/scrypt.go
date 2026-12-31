// Package enrol builds what the agent sends the controller when it plants fakes, and mints the secrets
// that stay on the laptop. Per CONTRACTS §2 the agent enrols only a salted, slow password HASH (never a
// usable password): the controller holds nothing it could log in with. A cookie fake carries no password
// -- its decoy session token is seed-derived and comes back from the controller to plant.
package enrol

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/scrypt"
)

// The scrypt parameters pinned in CONTRACTS §2 (A+B 2026-12-29): RFC 7914, N=16384 r=8 p=1, 32-byte key,
// 16-byte salt, standard base64. Interoperable with Python's hashlib.scrypt(n=16384, r=8, p=1, dklen=32).
const (
	scryptN    = 16384
	scryptR    = 8
	scryptP    = 1
	scryptDK   = 32
	scryptSalt = 16
)

// ScryptHash hashes a password into "scrypt$N$r$p$<salt_b64>$<dk_b64>" with a fresh random salt. The
// agent enrols this; it holds no usable password afterward.
func ScryptHash(password string) (string, error) {
	salt := make([]byte, scryptSalt)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, scryptDK)
	if err != nil {
		return "", err
	}
	b := base64.StdEncoding
	return fmt.Sprintf("scrypt$%d$%d$%d$%s$%s", scryptN, scryptR, scryptP,
		b.EncodeToString(salt), b.EncodeToString(dk)), nil
}

// ScryptVerify recomputes the hash from a presented password and compares in constant time. The Python
// controller's verify does the same with the stored salt/params, so a hash made here checks there.
func ScryptVerify(hash, password string) (bool, error) {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[0] != "scrypt" {
		return false, fmt.Errorf("enrol: malformed scrypt hash")
	}
	n, err := strconv.Atoi(parts[1])
	if err != nil {
		return false, err
	}
	r, err := strconv.Atoi(parts[2])
	if err != nil {
		return false, err
	}
	p, err := strconv.Atoi(parts[3])
	if err != nil {
		return false, err
	}
	salt, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := base64.StdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	dk, err := scrypt.Key([]byte(password), salt, n, r, p, len(want))
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(dk, want) == 1, nil
}
