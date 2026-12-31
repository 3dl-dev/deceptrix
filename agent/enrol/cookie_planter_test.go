package enrol

import (
	"database/sql"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"deceptrix/agent/store"

	_ "modernc.org/sqlite"
)

// the Edge v24 cookies table plus its real unique index, enough to exercise the plant path. (Kept in step
// with store's own fixture; store's tests validate it against the real browser schema.)
const cookiesTable = `CREATE TABLE cookies(creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL, encrypted_value BLOB NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL, is_secure INTEGER NOT NULL, is_httponly INTEGER NOT NULL, last_access_utc INTEGER NOT NULL, has_expires INTEGER NOT NULL, is_persistent INTEGER NOT NULL, priority INTEGER NOT NULL, samesite INTEGER NOT NULL, source_scheme INTEGER NOT NULL, source_port INTEGER NOT NULL, last_update_utc INTEGER NOT NULL, source_type INTEGER NOT NULL, has_cross_site_ancestor INTEGER NOT NULL, is_edgelegacycookie INTEGER DEFAULT 0, browser_provenance INTEGER DEFAULT 0);
CREATE UNIQUE INDEX cookies_unique_index ON cookies (host_key, top_frame_site_key, has_cross_site_ancestor, name, path, source_scheme, source_port)`

var cwKey = []byte("0123456789abcdef0123456789abcdef")

func cookieWriter(t *testing.T) *CookieWriter {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "Cookies"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(cookiesTable); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &CookieWriter{DB: db, Key: cwKey}
}

// A used cookie fake is planted with the service as host, the site's cookie name, and the controller's
// token as its (encrypted) value; the handle round-trips to the row and decrypts to the token; remove
// takes it back.
func TestCookieWriterPlantsAndRemoves(t *testing.T) {
	w := cookieWriter(t)
	last := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	f := Fake{ID: "abc", Store: "cookies", Service: "mail.corp", User: "sam", CookieName: "ESESSIONID",
		CreatedAt: last.AddDate(0, 0, -40), LastUsed: &last, TimesUsed: 5}

	handle, err := w.PlantCookie(f, "DECOY-TOKEN-xyz")
	if err != nil {
		t.Fatal(err)
	}

	var host, name string
	if err := w.DB.QueryRow(`select host_key, name from cookies where rowid=?`, mustID(t, handle)).Scan(&host, &name); err != nil {
		t.Fatal(err)
	}
	if host != "mail.corp" || name != "ESESSIONID" {
		t.Errorf("planted host=%q name=%q, want mail.corp / ESESSIONID", host, name)
	}
	tok, present, err := store.CheckCookie(w.DB, cwKey, mustID(t, handle))
	if err != nil || !present || tok != "DECOY-TOKEN-xyz" {
		t.Errorf("check: present=%v tok=%q err=%v, want DECOY-TOKEN-xyz", present, tok, err)
	}

	if err := w.Remove(f, handle); err != nil {
		t.Fatal(err)
	}
	if _, present, _ := store.CheckCookie(w.DB, cwKey, mustID(t, handle)); present {
		t.Error("cookie still present after remove")
	}
}

// A never-used fake has no live session to carry: planting is refused rather than writing a bogus cookie.
func TestCookieWriterRefusesNeverUsed(t *testing.T) {
	w := cookieWriter(t)
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f := Fake{ID: "x", Store: "cookies", Service: "mail.corp", User: "sam", CookieName: "ESESSIONID",
		CreatedAt: created, LastUsed: nil, TimesUsed: 0}
	if _, err := w.PlantCookie(f, "tok"); err == nil {
		t.Error("planted a cookie for a never-used fake; want refusal")
	}
}

func mustID(t *testing.T, handle string) int64 {
	t.Helper()
	id, err := strconv.ParseInt(handle, 10, 64)
	if err != nil {
		t.Fatalf("handle %q not a number: %v", handle, err)
	}
	return id
}
