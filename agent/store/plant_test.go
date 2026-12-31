package store

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// The v24 cookies schema WITH its real unique index, so insert-or-replace dedupes a re-plant the way
// Edge's own DB does (the plain fixture in cookies_test.go omits the index).
const cookiesSchemaIndexed = cookiesSchema + `;
CREATE UNIQUE INDEX cookies_unique_index ON cookies
(host_key, top_frame_site_key, has_cross_site_ancestor, name, path, source_scheme, source_port)`

// a 32-byte AES-256 OSCrypt key stand-in; on Windows this is the DPAPI-unprotected key.
var testKey = []byte("0123456789abcdef0123456789abcdef")

func plantDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Cookies")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(cookiesSchemaIndexed); err != nil {
		t.Fatal(err)
	}
	return db, path
}

// V10 uses a fresh nonce each call, so the same token encrypts to different bytes but decrypts back to
// the same value. This is why a fake is matched by its decrypted token, never by its blob.
func TestV10RoundTripAndFreshNonce(t *testing.T) {
	a, err := V10(testKey, "SESSION-TOKEN-xyz")
	if err != nil {
		t.Fatal(err)
	}
	b, err := V10(testKey, "SESSION-TOKEN-xyz")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Error("two V10 encryptions of the same token are byte-identical; nonce is not fresh")
	}
	for _, blob := range [][]byte{a, b} {
		got, err := FromV10(testKey, blob)
		if err != nil {
			t.Fatal(err)
		}
		if got != "SESSION-TOKEN-xyz" {
			t.Errorf("FromV10 = %q, want the original token", got)
		}
	}
	if _, err := FromV10(testKey, []byte("not-a-v10-blob")); err == nil {
		t.Error("FromV10 accepted a non-v10 blob")
	}
}

// The plant->survey->check->remove chain on a real sqlite Cookies DB: planting adds a recoverable fake,
// a survey subtracts it by its native handle, check proves it decrypts to the exact token, and remove
// undoes the plant while the person's own cookie is left exactly as it was.
func TestPlantCookieSurveyCheckRemove(t *testing.T) {
	db, path := plantDB(t)

	// the person's own cookie (a different host), so the store is in use and we can prove it untouched.
	realBlob, _ := V10(testKey, "REAL-USER-SESSION")
	realCreated := ToChrome(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	res, err := db.Exec(cookieInsert, realCreated, "real.example", "SID", realBlob, realCreated+1, realCreated, realCreated)
	if err != nil {
		t.Fatal(err)
	}
	realID, _ := res.LastInsertId()

	id, err := PlantCookie(db, testKey, CookiePlant{
		Host: "fake.example", Name: "SID", Token: "FAKE-SESSION-TOKEN",
		Created: time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}

	tok, present, err := CheckCookie(db, testKey, id)
	if err != nil || !present {
		t.Fatalf("check planted cookie: present=%v err=%v", present, err)
	}
	if tok != "FAKE-SESSION-TOKEN" {
		t.Errorf("planted cookie decrypts to %q, want FAKE-SESSION-TOKEN (decrypted-token equivalence)", tok)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// survey sees both; passing the planted native handle as `ours` subtracts our fake.
	if s, err := SurveyCookies(path, nil); err != nil || s.Entries != 2 {
		t.Fatalf("survey all: got %+v err=%v, want 2 entries", s, err)
	}
	if s, err := SurveyCookies(path, []int64{id}); err != nil || s.Entries != 1 {
		t.Fatalf("survey subtracting ours: got %+v err=%v, want 1 entry", s, err)
	}

	db2, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	n, err := RemoveCookie(db2, id)
	if err != nil || n != 1 {
		t.Fatalf("remove: n=%d err=%v, want 1", n, err)
	}
	if _, present, _ := CheckCookie(db2, testKey, id); present {
		t.Error("cookie still present after remove")
	}
	// the person's own cookie is untouched: still there, still its own value.
	tok, present, err = CheckCookie(db2, testKey, realID)
	if err != nil || !present || tok != "REAL-USER-SESSION" {
		t.Errorf("real cookie disturbed by remove: present=%v tok=%q err=%v", present, tok, err)
	}
}

// A customer's real cookie that shares (host, name) with our plant but differs in path/scheme/port is a
// different row under the 7-tuple unique index. Removing our plant must spare it (CONTRACTS §1 "everything
// else left exactly as it was"; Principle 6). This fails while remove/check key on (host, name) alone.
func TestRemoveCookieSparesCollidingReal(t *testing.T) {
	db, _ := plantDB(t)
	defer db.Close()

	id, err := PlantCookie(db, testKey, CookiePlant{Host: "shared.example", Name: "SID", Token: "FAKE-TOKEN",
		Created: time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}

	// the person's own cookie: same host+name, but path '/app' -> a distinct row the index permits.
	realBlob, _ := V10(testKey, "REAL-USER-SESSION")
	c := ToChrome(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if _, err := db.Exec(`insert into cookies
		(creation_utc, host_key, top_frame_site_key, name, value, encrypted_value, path, expires_utc,
		 is_secure, is_httponly, last_access_utc, has_expires, is_persistent, priority, samesite,
		 source_scheme, source_port, last_update_utc, source_type, has_cross_site_ancestor)
		values (?,?,'',?, '', ?, '/app', ?,1,1,?,1,1,1,1,2,443,?,1,0)`,
		c, "shared.example", "SID", realBlob, c+1, c, c); err != nil {
		t.Fatal(err)
	}

	// check reads OUR row by its handle, not the colliding real one.
	if tok, present, err := CheckCookie(db, testKey, id); err != nil || !present || tok != "FAKE-TOKEN" {
		t.Errorf("check by handle: present=%v tok=%q err=%v, want FAKE-TOKEN", present, tok, err)
	}

	n, err := RemoveCookie(db, id)
	if err != nil || n != 1 {
		t.Fatalf("remove by handle: n=%d err=%v, want 1", n, err)
	}
	// the person's own cookie survives, untouched.
	var count int
	var enc []byte
	if err := db.QueryRow(`select count(*), max(encrypted_value) from cookies
		where host_key='shared.example' and name='SID' and path='/app'`).Scan(&count, &enc); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("real cookie deleted by remove: %d rows at path /app, want 1", count)
	}
	if got, _ := FromV10(testKey, enc); got != "REAL-USER-SESSION" {
		t.Errorf("real cookie disturbed: decrypts to %q, want REAL-USER-SESSION", got)
	}
}

// Re-planting the same cookie is a refresh, not a duplicate: one row, holding the latest token.
func TestPlantCookieIdempotentRefresh(t *testing.T) {
	db, path := plantDB(t)
	defer db.Close()

	first, err := PlantCookie(db, testKey, CookiePlant{Host: "fake.example", Name: "SID", Token: "TOKEN-v1",
		Created: time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	second, err := PlantCookie(db, testKey, CookiePlant{Host: "fake.example", Name: "SID", Token: "TOKEN-v2",
		Created: time.Date(2026, 7, 1, 9, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Errorf("refresh changed the native handle: %d -> %d", first, second)
	}

	var count int
	if err := db.QueryRow(`select count(*) from cookies where host_key='fake.example' and name='SID'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("re-plant duplicated the row: %d rows, want 1", count)
	}
	if tok, _, _ := CheckCookie(db, testKey, second); tok != "TOKEN-v2" {
		t.Errorf("refresh kept the stale token %q, want TOKEN-v2", tok)
	}
	_ = path
}

// PatchCookie refreshes a planted cookie in place: last_access and expires move forward, the encrypted
// token and the original creation_utc stay put, and the row keeps its handle. This is how the agent
// refreshes a cookie with no secret in hand -- the token is already in the row.
func TestPatchCookieRefreshesDatesKeepsTokenAndCreation(t *testing.T) {
	db, _ := plantDB(t)
	created := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)
	id, err := PlantCookie(db, testKey, CookiePlant{Host: "mail.corp", Name: "session", Token: "DECOY-xyz", Created: created})
	if err != nil {
		t.Fatal(err)
	}
	var creationBefore int64
	if err := db.QueryRow(`select creation_utc from cookies where rowid=?`, id).Scan(&creationBefore); err != nil {
		t.Fatal(err)
	}

	newAccess := time.Date(2026, 12, 29, 17, 0, 0, 0, time.UTC)
	newExpires := newAccess.AddDate(0, 0, 14)
	if err := PatchCookie(db, id, newAccess, newExpires); err != nil {
		t.Fatal(err)
	}

	var creationAfter, lastAccess, expires int64
	if err := db.QueryRow(`select creation_utc, last_access_utc, expires_utc from cookies where rowid=?`, id).
		Scan(&creationAfter, &lastAccess, &expires); err != nil {
		t.Fatal(err)
	}
	if creationAfter != creationBefore {
		t.Errorf("creation_utc changed on refresh: %d -> %d", creationBefore, creationAfter)
	}
	if lastAccess != ToChrome(newAccess) || expires != ToChrome(newExpires) {
		t.Errorf("dates not moved forward: last_access=%d expires=%d", lastAccess, expires)
	}
	if tok, present, err := CheckCookie(db, testKey, id); err != nil || !present || tok != "DECOY-xyz" {
		t.Errorf("token not intact after refresh: present=%v tok=%q err=%v", present, tok, err)
	}
	// patching a row that isn't there is an error, not a silent no-op.
	if err := PatchCookie(db, id+999, newAccess, newExpires); err == nil {
		t.Error("PatchCookie on a missing rowid should error")
	}
}
