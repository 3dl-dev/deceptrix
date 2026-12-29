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
