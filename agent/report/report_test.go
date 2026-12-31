package report

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func mkdb(t *testing.T, path, schema string, inserts ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	for _, q := range inserts {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

// A profile with browser passwords (2 logins, one used) and one session cookie: what a thief would find.
func TestSurveyAggregatesPresentStores(t *testing.T) {
	dir := t.TempDir()
	mkdb(t, filepath.Join(dir, "Login Data"),
		"create table logins (id integer primary key, date_created integer, date_last_used integer, times_used integer)",
		"insert into logins values (1, 13300000000000000, 13300000000000000, 3)",
		"insert into logins values (2, 13300000000000000, 0, 0)")
	mkdb(t, filepath.Join(dir, "Network", "Cookies"),
		"create table cookies (host_key text not null, name text not null)",
		"insert into cookies values ('a.lab','sid')")

	r, err := Survey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Stores) != 2 {
		t.Fatalf("want 2 stores, got %d (%+v)", len(r.Stores), r.Stores)
	}
	if r.TotalEntries != 3 {
		t.Fatalf("want 3 entries, got %d", r.TotalEntries)
	}
	if !r.AnyInUse {
		t.Fatal("want any_in_use true")
	}
}

// A store whose file is absent contributes nothing (a thief finds what is there, no error for what isn't).
func TestSurveySkipsMissingStores(t *testing.T) {
	r, err := Survey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Stores) != 0 || r.TotalEntries != 0 || r.AnyInUse {
		t.Fatalf("want empty report for a profile with no stores, got %+v", r)
	}
}

// SurveyWithCredentials folds the Credential Manager store into the aggregate when a lister is given,
// subtracting our planted targets by name; a nil lister (off Windows) leaves the browser stores alone.
func TestSurveyWithCredentials(t *testing.T) {
	dir := t.TempDir() // no browser stores present: isolates the Credential Manager contribution
	lister := func() ([]string, error) {
		return []string{"git.corp", "vpn.corp", "fake.corp"}, nil
	}
	r, err := SurveyWithCredentials(dir, lister, []string{"fake.corp"})
	if err != nil {
		t.Fatal(err)
	}
	var cred *struct {
		entries int
		inUse   bool
	}
	for _, s := range r.Stores {
		if s.Store == "credential_manager" {
			cred = &struct {
				entries int
				inUse   bool
			}{s.Entries, s.InUse}
		}
	}
	if cred == nil {
		t.Fatal("credential_manager store missing from the aggregate")
	}
	if cred.entries != 2 || !cred.inUse {
		t.Errorf("credential_manager = {entries %d inUse %v}, want {2 true}", cred.entries, cred.inUse)
	}
	if r.TotalEntries != 2 || !r.AnyInUse {
		t.Errorf("rollup = {total %d anyInUse %v}, want {2 true}", r.TotalEntries, r.AnyInUse)
	}

	// nil lister: no credential_manager store at all.
	r2, err := SurveyWithCredentials(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range r2.Stores {
		if s.Store == "credential_manager" {
			t.Error("nil lister should not add a credential_manager store")
		}
	}
}
