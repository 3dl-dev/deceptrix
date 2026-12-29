package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"time"
)

// ToChrome converts a time to Edge's epoch: microseconds since 1601-01-01 UTC. Inverse of fromChrome;
// goes via Unix microseconds to avoid the time.Duration overflow the >292-year span would cause.
func ToChrome(t time.Time) int64 {
	return t.UTC().UnixMicro() + chromeToUnixMicros
}

// V10 encrypts text the way Edge/Chromium store a cookie's encrypted_value: the tag "v10", a fresh 12-byte
// nonce, then AES-256-GCM(ciphertext||tag) under the profile's OSCrypt key, no associated data -- the same
// path the password store uses. The caller supplies the key (DPAPI-unprotected on the machine); it never
// leaves there.
func V10(key []byte, text string) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(append([]byte("v10"), nonce...), gcm.Seal(nil, nonce, []byte(text), nil)...), nil
}
