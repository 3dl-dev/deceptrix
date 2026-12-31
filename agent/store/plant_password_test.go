package store

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// a login row as the browser leaves it right after saving: real encrypted secret, but date_created=now
// and times_used=0 (the batch tell the patch step fixes).
func insertSaved(t *testing.T, db *sql.DB, realm, user string, secret []byte) int64 {
	t.Helper()
	nowChrome := ToChrome(time.Now())
	res, err := db.Exec(`insert into logins (origin_url, username_value, password_value, signon_realm,
		date_created, blacklisted_by_user, scheme, times_used, date_last_used)
		values (?,?,?,?,?,0,0,0,0)`, "https://"+realm+"/", user, secret, realm, nowChrome)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func loginsDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Login Data")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(loginsSchema); err != nil {
		t.Fatal(err)
	}
	return db, path
}

func passwordValue(t *testing.T, path string, id int64) []byte {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var b []byte
	if err := db.QueryRow(`select password_value from logins where id=?`, id).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return b
}

// The two-step plant's second half: the browser-saved fake is found by realm+user, its dates and count
// are patched to the invented record, and its browser-encrypted secret is left exactly as it was.
func TestPatchPasswordShapesAndKeepsSecret(t *testing.T) {
	db, path := loginsDB(t)
	secret := []byte("browser-encrypted-v10-blob-bytes")
	realID := insertSaved(t, db, "real.example", "person@real.example", []byte("real-secret"))
	fakeID := insertSaved(t, db, "fake.example", "sam@fake.example", secret)

	found, ok, err := FindPassword(db, "fake.example", "sam@fake.example")
	if err != nil || !ok || found != fakeID {
		t.Fatalf("FindPassword = %d ok=%v err=%v, want %d", found, ok, err, fakeID)
	}

	created := time.Date(2026, 3, 2, 8, 0, 0, 0, time.UTC)
	lastUsed := time.Date(2026, 12, 20, 18, 30, 0, 0, time.UTC)
	if err := PatchPassword(db, fakeID, created, lastUsed, 11); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// the shape now matches the invented record (dates round-trip through chrome-epoch microseconds).
	shape, err := ShapePasswords(path, []int64{realID}) // subtract the real row, keep only the fake
	if err != nil {
		t.Fatal(err)
	}
	if len(shape) != 1 {
		t.Fatalf("got %d shaped entries, want 1", len(shape))
	}
	e := shape[0]
	if !e.CreatedAt.Equal(created) {
		t.Errorf("created = %s, want %s", e.CreatedAt, created)
	}
	if e.TimesUsed != 11 {
		t.Errorf("times_used = %d, want 11", e.TimesUsed)
	}
	if e.LastUsed == nil || !e.LastUsed.Equal(lastUsed) {
		t.Errorf("last_used = %v, want %s", e.LastUsed, lastUsed)
	}
	// the browser's encrypted secret is untouched.
	if got := passwordValue(t, path, fakeID); !bytes.Equal(got, secret) {
		t.Errorf("password_value changed by the patch: %q != %q", got, secret)
	}
}

// A never-used fake keeps date_last_used = 0 and times_used = 0 after the patch, so it never reads as
// freshly used.
func TestPatchPasswordNeverUsed(t *testing.T) {
	db, path := loginsDB(t)
	id := insertSaved(t, db, "fake.example", "sam@fake.example", []byte("secret"))
	created := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	if err := PatchPassword(db, id, created, time.Time{}, 0); err != nil {
		t.Fatal(err)
	}
	db.Close()

	shape, err := ShapePasswords(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(shape) != 1 || shape[0].TimesUsed != 0 || shape[0].LastUsed != nil {
		t.Fatalf("never-used shape wrong: %+v", shape)
	}
	if !shape[0].CreatedAt.Equal(created) {
		t.Errorf("created = %s, want %s", shape[0].CreatedAt, created)
	}
}

// Patching a row that is not there is an error, not a silent no-op.
func TestPatchPasswordMissingRow(t *testing.T) {
	db, _ := loginsDB(t)
	defer db.Close()
	if err := PatchPassword(db, 999, time.Now(), time.Now(), 3); err == nil {
		t.Error("PatchPassword on a missing row should error")
	}
}

// Remove undoes a plant by its handle and leaves the person's own login untouched.
func TestRemovePassword(t *testing.T) {
	db, path := loginsDB(t)
	realID := insertSaved(t, db, "real.example", "person@real.example", []byte("real-secret"))
	fakeID := insertSaved(t, db, "fake.example", "sam@fake.example", []byte("fake-secret"))

	n, err := RemovePassword(db, fakeID)
	if err != nil || n != 1 {
		t.Fatalf("remove: n=%d err=%v, want 1", n, err)
	}
	db.Close()

	if s, err := SurveyPasswords(path, nil); err != nil || s.Entries != 1 {
		t.Fatalf("after remove survey = %+v err=%v, want 1 entry (the real one)", s, err)
	}
	if got := passwordValue(t, path, realID); !bytes.Equal(got, []byte("real-secret")) {
		t.Errorf("real login disturbed by remove: %q", got)
	}
}
