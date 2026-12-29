package store

import (
	"crypto/aes"
	"crypto/cipher"
	"testing"
	"time"
)

// V10 must produce exactly what Edge (and a harvester like HackBrowserData) decrypts: "v10" + 12-byte
// nonce + AES-256-GCM, decryptable with the same key back to the token.
func TestV10FramesAndRoundTrips(t *testing.T) {
	key := make([]byte, 32) // AES-256 key; zeros are fine for a round-trip check
	blob, err := V10(key, "a-session-token")
	if err != nil {
		t.Fatal(err)
	}
	if string(blob[:3]) != "v10" {
		t.Fatalf("want v10 prefix, got %q", blob[:3])
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	if len(blob) < 3+gcm.NonceSize() {
		t.Fatalf("blob too short: %d", len(blob))
	}
	nonce, ct := blob[3:3+gcm.NonceSize()], blob[3+gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(pt) != "a-session-token" {
		t.Fatalf("round-trip got %q", pt)
	}
}

func TestToChromeInvertsFromChrome(t *testing.T) {
	want := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	if got := fromChrome(ToChrome(want)); !got.Equal(want) {
		t.Fatalf("ToChrome/fromChrome not inverse: %v vs %v", got, want)
	}
}
