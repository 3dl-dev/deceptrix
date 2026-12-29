package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// The real Edge `logins` schema (version 145), from tests/data/edge_login_sample.json.
const loginsSchema = `CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR, username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR, signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL, scheme INTEGER NOT NULL, password_type INTEGER, times_used INTEGER, form_data BLOB, display_name VARCHAR, icon_url VARCHAR, federation_url VARCHAR, skip_zero_click INTEGER, generation_upload_status INTEGER, possible_username_pairs BLOB, id INTEGER PRIMARY KEY AUTOINCREMENT, date_last_used INTEGER NOT NULL DEFAULT 0, moving_blocked_for BLOB, date_password_modified INTEGER NOT NULL DEFAULT 0, sender_email VARCHAR, sender_name VARCHAR, date_received INTEGER, sharing_notification_displayed INTEGER NOT NULL DEFAULT 0, keychain_identifier BLOB, sender_profile_image_url VARCHAR, date_last_filled INTEGER NOT NULL DEFAULT 0, actor_login_approved INTEGER NOT NULL DEFAULT 0, UNIQUE (origin_url, username_element, username_value, password_element, signon_realm))`

const created = int64(13_350_000_000_000_000) // microseconds since 1601

// loginDataFixture writes a Login Data file with three rows in insert order (ids 1,2,3):
// 1 a used login we will treat as ours, 2 a used real login, 3 a never-used real login.
func loginDataFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Login Data")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(loginsSchema); err != nil {
		t.Fatal(err)
	}
	ins := `insert into logins (origin_url, username_value, signon_realm, date_created, blacklisted_by_user, scheme, times_used, date_last_used) values (?,?,?,?,0,0,?,?)`
	rows := []struct {
		realm, user      string
		timesUsed, last  int64
	}{
		{"https://reports.lab/", "ana", 4, created + 9_000_000}, // id 1 (ours)
		{"https://mail.lab/", "ana", 7, created + 5_000_000},    // id 2 (real, used)
		{"https://wiki.lab/", "ana", 0, 0},                      // id 3 (real, never used)
	}
	for _, r := range rows {
		url := r.realm + "login"
		if _, err := db.Exec(ins, url, r.user, r.realm, created, r.timesUsed, r.last); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSurveyPasswordsSubtractsOursAndCountsTheRest(t *testing.T) {
	path := loginDataFixture(t)
	s, err := SurveyPasswords(path, []int64{1}) // id 1 is ours
	if err != nil {
		t.Fatal(err)
	}
	if s.Store != "passwords" || !s.InUse || s.Entries != 2 {
		t.Fatalf("got %+v, want {passwords true 2}", s)
	}
}

func TestSurveyPasswordsReadsNoNames(t *testing.T) {
	// A survey touches only the id column; it must succeed and report counts without any name/secret.
	path := loginDataFixture(t)
	s, err := SurveyPasswords(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Entries != 3 || !s.InUse {
		t.Fatalf("got %+v, want 3 entries in use", s)
	}
}

func TestShapePasswordsIsDatesAndCountsOnly(t *testing.T) {
	path := loginDataFixture(t)
	shape, err := ShapePasswords(path, []int64{1}) // subtract ours
	if err != nil {
		t.Fatal(err)
	}
	if len(shape) != 2 {
		t.Fatalf("want 2 own entries, got %d", len(shape))
	}
	var used, never *Entry
	for i := range shape {
		if shape[i].TimesUsed > 0 {
			used = &shape[i]
		} else {
			never = &shape[i]
		}
	}
	if used == nil || used.LastUsed == nil || used.TimesUsed != 7 {
		t.Fatalf("used entry wrong: %+v", used)
	}
	if never == nil || never.LastUsed != nil || never.TimesUsed != 0 {
		t.Fatalf("never-used entry should have nil last_used: %+v", never)
	}
	if used.CreatedAt != fromChrome(created) {
		t.Fatalf("created_at not decoded from chrome micros: %v", used.CreatedAt)
	}
}
