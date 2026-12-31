package enrol

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"deceptrix/agent/fit"
)

// The enrol client POSTs the minimal §2 body to /enrol and parses {accepted, tokens}. The stub controller
// asserts the wire shape (no plant-local dates) and returns a cookie token keyed by the cookie fake's id.
func TestClientEnrolPostsMinimalWireAndParsesTokens(t *testing.T) {
	specs := []PlantSpec{
		{Store: "passwords", Service: "git.corp", User: "sam", Record: fit.Record{CreatedAt: now.AddDate(0, 0, -100), LastUsed: now.AddDate(0, 0, -2), TimesUsed: 9}},
		{Store: "cookies", Service: "mail.corp", User: "sam", Record: fit.Record{CreatedAt: now.AddDate(0, 0, -30), LastUsed: now.AddDate(0, 0, -1), TimesUsed: 5}},
	}
	e, _, err := Build("LT-1", "sam", specs)
	if err != nil {
		t.Fatal(err)
	}
	cookieID := e.Fakes[1].ID

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/enrol" || r.Method != http.MethodPost {
			t.Errorf("got %s %s, want POST /enrol", r.Method, r.URL.Path)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("content-type %q, want application/json", ct)
		}
		var got struct {
			Laptop, User string
			Fakes        []map[string]json.RawMessage
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		if got.Laptop != "LT-1" || got.User != "sam" || len(got.Fakes) != 2 {
			t.Errorf("enrol body = %s", body)
		}
		allowed := map[string]bool{"id": true, "store": true, "service": true, "user": true, "password_hash": true}
		for _, f := range got.Fakes {
			for k := range f {
				if !allowed[k] {
					t.Errorf("forbidden field %q on the wire: %s", k, body)
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(Accepted{Accepted: true, Tokens: map[string]string{cookieID: "DECOY-SESSION-TOKEN"}})
	}))
	defer srv.Close()

	acc, err := NewClient(srv.URL).Enrol(e)
	if err != nil {
		t.Fatal(err)
	}
	if !acc.Accepted {
		t.Fatal("accepted = false, want true")
	}
	if acc.Tokens[cookieID] != "DECOY-SESSION-TOKEN" {
		t.Errorf("cookie token = %q, want DECOY-SESSION-TOKEN", acc.Tokens[cookieID])
	}
	if len(acc.Tokens) != 1 {
		t.Errorf("tokens has %d entries, want 1 (cookie only)", len(acc.Tokens))
	}
}

// A controller rejection is a valid reply, not a transport error: Accepted=false with a reason, and the
// caller plants nothing.
func TestClientEnrolRejectionIsNotError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(Accepted{Accepted: false, Reason: "plaintext credential detected"})
	}))
	defer srv.Close()

	acc, err := NewClient(srv.URL).Enrol(Enrolment{Laptop: "LT-1", User: "sam"})
	if err != nil {
		t.Fatalf("rejection surfaced as error: %v", err)
	}
	if acc.Accepted || acc.Reason != "plaintext credential detected" {
		t.Errorf("got %+v, want accepted=false with the reason", acc)
	}
}

// A non-2xx response IS an error (and the caller plants nothing).
func TestClientEnrolServerErrorIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	if _, err := NewClient(srv.URL).Enrol(Enrolment{}); err == nil {
		t.Error("500 did not surface as an error")
	}
}

// /planted posts {laptop, user, handles:{id->native_handle}} with handles as opaque strings.
func TestClientPlanted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/planted" {
			t.Errorf("path %s, want /planted", r.URL.Path)
		}
		var got struct {
			Laptop, User string
			Handles      map[string]string
		}
		json.NewDecoder(r.Body).Decode(&got)
		if got.Laptop != "LT-1" || got.User != "sam" || got.Handles["id-1"] != "42" || got.Handles["id-2"] != "Target/name" {
			t.Errorf("planted body = %+v", got)
		}
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	}))
	defer srv.Close()
	err := NewClient(srv.URL).Planted("LT-1", "sam", map[string]string{"id-1": "42", "id-2": "Target/name"})
	if err != nil {
		t.Fatal(err)
	}
}

// /forget posts {ids:[...]} -- just the minted ids.
func TestClientForget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/forget" {
			t.Errorf("path %s, want /forget", r.URL.Path)
		}
		var got struct {
			IDs []string `json:"ids"`
		}
		json.NewDecoder(r.Body).Decode(&got)
		if len(got.IDs) != 2 || got.IDs[0] != "id-1" {
			t.Errorf("forget body = %+v", got)
		}
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	}))
	defer srv.Close()
	if err := NewClient(srv.URL).Forget([]string{"id-1", "id-2"}); err != nil {
		t.Fatal(err)
	}
}

// Cross-check against the controller session's exact landed /enrol reply shape (deceptrix-dev 4995aab):
// {accepted, ids, cookies:{id:{name,token}}, tokens:{id:token}}. The agent must read the seed-derived name
// from cookies[id], tolerate the extra `ids` field, and (next increment) read the assembled login form from
// logins[id]. This pins our parser to their wire so the ESESSIONID class of bug stays structurally closed.
func TestParsesControllerReplyWireShape(t *testing.T) {
	// cookie reply, exactly as the controller emits it (note the extra top-level "ids").
	cookieWire := `{"accepted":true,"ids":["c1"],` +
		`"cookies":{"c1":{"name":"session","token":"P-QVvg7gi68M2_PaSX8Nw3fED1SMn188D8RFKJVRxl8"}},` +
		`"tokens":{"c1":"P-QVvg7gi68M2_PaSX8Nw3fED1SMn188D8RFKJVRxl8"}}`
	var a Accepted
	if err := json.Unmarshal([]byte(cookieWire), &a); err != nil {
		t.Fatalf("parse cookie reply: %v", err)
	}
	if !a.Accepted {
		t.Error("accepted should be true")
	}
	name, token := a.cookieGrant("c1")
	if name != "session" || token != "P-QVvg7gi68M2_PaSX8Nw3fED1SMn188D8RFKJVRxl8" {
		t.Errorf("cookieGrant = (%q,%q), want the controller's name+token from cookies{}", name, token)
	}

	// login reply, the assembled form shape we settled for the password path.
	loginWire := `{"accepted":true,"ids":["p1"],` +
		`"logins":{"p1":{"origin_url":"http://mail.corp/users/sign_in","signon_realm":"http://mail.corp/",` +
		`"username_element":"userid","password_element":"passwd"}}}`
	var b Accepted
	if err := json.Unmarshal([]byte(loginWire), &b); err != nil {
		t.Fatalf("parse login reply: %v", err)
	}
	got := b.Logins["p1"]
	want := LoginForm{"http://mail.corp/users/sign_in", "http://mail.corp/", "userid", "passwd"}
	if got != want {
		t.Errorf("logins[p1] = %+v, want %+v", got, want)
	}
}
