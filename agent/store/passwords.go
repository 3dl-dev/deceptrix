package store

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite" // pure-Go SQLite: cross-compiles to Windows with no cgo
)

// The browser-passwords store is Edge's "Login Data" SQLite file, table `logins`. The native handle of an
// entry is its row `id` (an integer, never a name), so the controller can pass our planted ids as `ours`
// and a survey subtracts our fakes without the agent reading any name or keeping a list of its own.

func openRO(path string) (*sql.DB, error) {
	// immutable=1: read a file Edge may hold open, and never write to it.
	return sql.Open("sqlite", fmt.Sprintf("file:%s?mode=ro&immutable=1", path))
}

func ourSet(ours []int64) map[int64]bool {
	skip := make(map[int64]bool, len(ours))
	for _, id := range ours {
		skip[id] = true
	}
	return skip
}

// SurveyPasswords reports the Login Data store: how many of the person's own entries there are (ours
// subtracted) and whether it is in use. Reads only row ids -- no names, no secrets.
func SurveyPasswords(path string, ours []int64) (Survey, error) {
	db, err := openRO(path)
	if err != nil {
		return Survey{}, err
	}
	defer db.Close()
	skip := ourSet(ours)
	rows, err := db.Query("select id from logins")
	if err != nil {
		return Survey{}, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return Survey{}, err
		}
		if !skip[id] {
			n++
		}
	}
	return Survey{Store: "passwords", InUse: n > 0, Entries: n}, rows.Err()
}

// ShapePasswords returns the usage shape of the person's own entries (ours subtracted), to fit new fakes
// to this person. Dates and counts only; it never leaves the laptop. last_used is nil when never used.
func ShapePasswords(path string, ours []int64) ([]Entry, error) {
	db, err := openRO(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	skip := ourSet(ours)
	rows, err := db.Query("select id, date_created, date_last_used, times_used from logins")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var id, created, lastUsed, timesUsed int64
		if err := rows.Scan(&id, &created, &lastUsed, &timesUsed); err != nil {
			return nil, err
		}
		if skip[id] {
			continue
		}
		e := Entry{CreatedAt: fromChrome(created), TimesUsed: int(timesUsed)}
		if timesUsed > 0 && lastUsed > 0 {
			t := fromChrome(lastUsed)
			e.LastUsed = &t
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
