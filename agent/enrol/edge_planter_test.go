package enrol

import (
	"database/sql"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"deceptrix/agent/store"

	_ "modernc.org/sqlite"
)

func edgePlanter(t *testing.T) *EdgePlanter {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "Cookies"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(cookiesTable); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return NewEdgePlanter(db, cwKey)
}

// EdgePlanter is a full Planter: the compiler check plus the cookie path end to end through it.
var _ Planter = (*EdgePlanter)(nil)

func TestEdgePlanterCookiePath(t *testing.T) {
	p := edgePlanter(t)
	last := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	f := Fake{ID: "c1", Store: cookieStore, Service: "mail.corp", User: "ana.keller", CookieName: "ESESSIONID",
		CreatedAt: last.AddDate(0, 0, -30), LastUsed: &last, TimesUsed: 7}

	handle, err := p.PlantCookie(f, "DECOY-abc")
	if err != nil {
		t.Fatal(err)
	}
	tok, present, err := store.CheckCookie(p.Cookies.DB, cwKey, mustID(t, handle))
	if err != nil || !present || tok != "DECOY-abc" {
		t.Fatalf("planted cookie: present=%v tok=%q err=%v, want DECOY-abc", present, tok, err)
	}
	if err := p.Remove(f, handle); err != nil {
		t.Fatal(err)
	}
	if _, present, _ := store.CheckCookie(p.Cookies.DB, cwKey, mustID(t, handle)); present {
		t.Error("cookie still present after remove")
	}
}

// The password and Credential Manager paths refuse a live plant until the test machine validates them, so a
// batch that includes one fails loudly (and the driver rolls back) rather than planting blind.
func TestEdgePlanterHoldsPasswordAndCredential(t *testing.T) {
	p := edgePlanter(t)
	pw := Fake{ID: "p1", Store: passwordStore, Service: "mail.corp", User: "ana.keller"}
	if _, err := p.PlantPassword(pw, "secret"); err == nil {
		t.Error("password plant should be held for a live run, but it succeeded")
	}
	cm := Fake{ID: "m1", Store: credManStore, Service: "mail.corp", User: "ana.keller"}
	if _, err := p.PlantCredential(cm, "secret"); err == nil {
		t.Error("credential manager plant should be unbuilt, but it succeeded")
	}
	// Remove on a store we never plant is an explicit error, not a silent no-op.
	if err := p.Remove(pw, "whatever"); err == nil || !strings.Contains(err.Error(), "nothing to remove") {
		t.Errorf("remove of a non-cookie store: err=%v, want a 'nothing to remove' error", err)
	}
}

// RefreshFake extends a planted cookie's expiry in place (token + creation intact), and refuses a password
// refresh until the password path is live -- the lifecycle twin of the plant gate.
func TestEdgePlanterRefreshCookieAndGatesPassword(t *testing.T) {
	p := edgePlanter(t)
	last := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	f := Fake{ID: "c1", Store: cookieStore, Service: "mail.corp", User: "ana", CookieName: "session",
		CreatedAt: last.AddDate(0, 0, -20), LastUsed: &last, TimesUsed: 3}
	handle, err := p.PlantCookie(f, "DECOY")
	if err != nil {
		t.Fatal(err)
	}
	fresh := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	if err := p.RefreshFake(cookieStore, handle, fresh); err != nil {
		t.Fatal(err)
	}
	var expires int64
	if err := p.Cookies.DB.QueryRow(`select expires_utc from cookies where rowid=?`, mustID(t, handle)).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	if expires != store.ToChrome(fresh.Add(cookieLifetime)) {
		t.Errorf("expiry not extended to fresh+14d: got chrome %d", expires)
	}
	if tok, present, _ := store.CheckCookie(p.Cookies.DB, cwKey, mustID(t, handle)); !present || tok != "DECOY" {
		t.Errorf("token not intact after refresh: present=%v tok=%q", present, tok)
	}
	if err := p.RefreshFake(passwordStore, "1", fresh); err == nil {
		t.Error("password refresh should be gated until the password path is live")
	}
}

// the Edge logins table, enough to exercise the password plant path (kept in step with store's fixture,
// which store's own tests validate against the real browser schema).
const loginsTable = `CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR, username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR, signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL, scheme INTEGER NOT NULL, password_type INTEGER, times_used INTEGER, form_data BLOB, display_name VARCHAR, icon_url VARCHAR, federation_url VARCHAR, skip_zero_click INTEGER, generation_upload_status INTEGER, possible_username_pairs BLOB, id INTEGER PRIMARY KEY AUTOINCREMENT, date_last_used INTEGER NOT NULL DEFAULT 0, moving_blocked_for BLOB, date_password_modified INTEGER NOT NULL DEFAULT 0, sender_email VARCHAR, sender_name VARCHAR, date_received INTEGER, sharing_notification_displayed INTEGER NOT NULL DEFAULT 0, keychain_identifier BLOB, sender_profile_image_url VARCHAR, date_last_filled INTEGER NOT NULL DEFAULT 0, actor_login_approved INTEGER NOT NULL DEFAULT 0, UNIQUE (origin_url, username_element, username_value, password_element, signon_realm))`

// When the password path is explicitly enabled (after a test machine validates it), the composite planter
// writes a real, decryptable login row and takes it back on Remove. This proves the wiring; the gate above
// is what keeps it off until then.
func TestEdgePlanterPasswordPathWhenEnabled(t *testing.T) {
	ldb, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "Login Data"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ldb.Exec(loginsTable); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ldb.Close() })

	p := edgePlanter(t)
	p.Passwords = &PasswordWriter{DB: ldb, Key: cwKey}
	p.PasswordLive = true // what a validated deployment flips

	last := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	f := Fake{ID: "p1", Store: passwordStore, Service: "mail.corp", User: "ana.keller",
		OriginURL: "https://mail.corp/users/sign_in", SignonRealm: "https://mail.corp/",
		UserField: "userid", PassField: "passwd",
		CreatedAt: last.AddDate(0, 0, -40), LastUsed: &last, TimesUsed: 6}

	handle, err := p.PlantPassword(f, "s3cr3t-plaintext")
	if err != nil {
		t.Fatal(err)
	}
	// The row is findable by realm+username and its stored password decrypts to the plaintext we planted.
	id, found, err := store.FindPassword(ldb, "https://mail.corp/", "ana.keller")
	if err != nil || !found || strconv.FormatInt(id, 10) != handle {
		t.Fatalf("find planted login: id=%d found=%v err=%v (handle %s)", id, found, err, handle)
	}
	var blob []byte
	if err := ldb.QueryRow(`select password_value from logins where id=?`, id).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	pw, err := store.FromV10(cwKey, blob)
	if err != nil || pw != "s3cr3t-plaintext" {
		t.Fatalf("decrypt planted password: %q err=%v, want s3cr3t-plaintext", pw, err)
	}
	if err := p.Remove(f, handle); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := store.FindPassword(ldb, "https://mail.corp/", "ana.keller"); found {
		t.Error("login still present after remove")
	}
}
