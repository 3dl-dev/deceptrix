package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// The real Edge Cookies schema (version 24), from tests/data/edge_cookies_schema.sql.
const cookiesSchema = `CREATE TABLE cookies(creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL, encrypted_value BLOB NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL, is_secure INTEGER NOT NULL, is_httponly INTEGER NOT NULL, last_access_utc INTEGER NOT NULL, has_expires INTEGER NOT NULL, is_persistent INTEGER NOT NULL, priority INTEGER NOT NULL, samesite INTEGER NOT NULL, source_scheme INTEGER NOT NULL, source_port INTEGER NOT NULL, last_update_utc INTEGER NOT NULL, source_type INTEGER NOT NULL, has_cross_site_ancestor INTEGER NOT NULL, is_edgelegacycookie INTEGER DEFAULT 0, browser_provenance INTEGER DEFAULT 0)`

func cookiesFixture(t *testing.T, hosts ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Cookies")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(cookiesSchema); err != nil {
		t.Fatal(err)
	}
	ins := `insert into cookies (creation_utc, host_key, top_frame_site_key, name, value, encrypted_value, path, expires_utc, is_secure, is_httponly, last_access_utc, has_expires, is_persistent, priority, samesite, source_scheme, source_port, last_update_utc, source_type, has_cross_site_ancestor) values (?,?,'',?, '', ?, '/', ?, 1, 1, ?, 1, 1, 1, 1, 2, 443, ?, 1, 0)`
	for _, h := range hosts {
		if _, err := db.Exec(ins, created, h, "sid", []byte("v10blob"), created+1, created, created); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSurveyCookiesCountsByRowidAndSubtractsOurs(t *testing.T) {
	path := cookiesFixture(t, "reports.lab", "mail.lab", "wiki.lab") // rowids 1,2,3
	s, err := SurveyCookies(path, []int64{1})                        // rowid 1 is ours
	if err != nil {
		t.Fatal(err)
	}
	if s.Store != "cookies" || !s.InUse || s.Entries != 2 {
		t.Fatalf("got %+v, want {cookies true 2}", s)
	}
}

func TestSurveyCookiesEmptyIsNotInUse(t *testing.T) {
	path := cookiesFixture(t) // no rows: a genuine but empty Edge Cookies file
	s, err := SurveyCookies(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.InUse || s.Entries != 0 {
		t.Fatalf("got %+v, want not in use, 0 entries", s)
	}
}
