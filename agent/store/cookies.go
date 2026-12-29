package store

// The browser-cookies store is Edge's Cookies SQLite (version 24), table `cookies`. It has no integer
// primary key column; its implicit rowid is the native handle (an integer, not a name), so a survey
// subtracts our planted cookies by rowid without reading host_key or name. A survey is counts only.
//
// Cookies have no native use-count, so the agent does not report a {created_at,last_used,times_used}
// shape for this store the way it does for passwords; the usage picture for fitting comes from the
// password/history stores. What a thief would find here is "how many session cookies, any in use".

// SurveyCookies reports Edge's Cookies store: the person's own cookie count (ours subtracted) and whether
// it is in use. Reads only rowids -- no host, no name, no value.
func SurveyCookies(path string, ours []int64) (Survey, error) {
	db, err := openRO(path)
	if err != nil {
		return Survey{}, err
	}
	defer db.Close()
	skip := ourSet(ours)
	rows, err := db.Query("select rowid from cookies")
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
	return Survey{Store: "cookies", InUse: n > 0, Entries: n}, rows.Err()
}
