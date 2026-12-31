package enrol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func pinOf(srv *httptest.Server) string {
	sum := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// Every call after joining carries the identity the controller handed out; joining itself carries none.
func TestJoinThenEveryCallCarriesTheIdentity(t *testing.T) {
	seen := map[string]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Path] = r.Header.Get("Authorization")
		if r.URL.Path == "/join" {
			var got map[string]string
			json.NewDecoder(r.Body).Decode(&got)
			if len(got) != 1 || got["code"] != "one-time" {
				t.Errorf("join body = %v", got)
			}
			json.NewEncoder(w).Encode(Joined{Laptop: "LT-1", Identity: "who-i-am"})
			return
		}
		w.Write([]byte(`{"accepted": true}`))
	}))
	defer srv.Close()

	c, err := NewPinnedClient(srv.URL, pinOf(srv))
	if err != nil {
		t.Fatal(err)
	}
	joined, err := c.Join("one-time")
	if err != nil {
		t.Fatal(err)
	}
	if joined.Laptop != "LT-1" || joined.Identity != "who-i-am" || c.Identity != "who-i-am" {
		t.Fatalf("joined = %+v, client identity %q", joined, c.Identity)
	}
	if _, err := c.Enrol(Enrolment{}); err != nil {
		t.Fatal(err)
	}
	if err := c.Planted("LT-1", "ana", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Forget(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Orders(); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"/join": "", "/enrol": "Bearer who-i-am", "/planted": "Bearer who-i-am",
		"/forget": "Bearer who-i-am", "/orders": "Bearer who-i-am"} {
		if got, called := seen[path]; !called || got != want {
			t.Errorf("%s carried %q (called %v), want %q", path, got, called, want)
		}
	}
}

// A controller with any other key gets nothing: not the code, not the identity.
func TestAnImpostorIsNeverSpokenTo(t *testing.T) {
	called := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()
	c, err := NewPinnedClient(srv.URL, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Join("one-time"); err == nil {
		t.Error("joined a controller with the wrong key")
	}
	c.Identity = "who-i-am"
	if _, err := c.Orders(); err == nil {
		t.Error("asked a controller with the wrong key for orders")
	}
	if called {
		t.Error("a request reached the impostor")
	}
}

func TestPinnedClientRefusesPlainHTTPAndABadPin(t *testing.T) {
	for _, bad := range [][2]string{{"http://control:8443", strings.Repeat("ab", 32)}, {"https://control:8443", "abcd"},
		{"https://control:8443", strings.Repeat("zz", 32)}, {"https://control:8443", ""}} {
		if _, err := NewPinnedClient(bad[0], bad[1]); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

// A redirect would carry the identity somewhere the controller did not mean, so none is followed.
func TestRedirectsAreNotFollowed(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			t.Error("followed the redirect")
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, err := NewPinnedClient(srv.URL, pinOf(srv))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Orders(); err == nil {
		t.Error("a redirect was taken for an answer")
	}
}
