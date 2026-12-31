package store

import (
	"database/sql"
	"fmt"
	"time"
)

// A fake login is planted by writing its row directly (PlantPassword, in plant_password_insert.go): the
// password is v10/AES-GCM-encrypted with the browser's own key, the same mechanism as the cookie plant
// proven harvestable live in K3. (The older note here that a real browser-save was required is stale;
// treat direct insert as the default until a test machine shows a directly-inserted login needs browser
// provenance to appear or autofill.) Find/Patch/Remove below operate on an already-present login by its
// native handle -- used to refresh a planted login's dates in place, and to undo a plant.

// FindPassword returns the native handle (row id) of a browser-saved login, matched by its signon_realm
// and username so the agent can patch the row it just had the browser save. A name is read transiently
// here to find our own row; nothing is persisted, logged or sent.
func FindPassword(db *sql.DB, signonRealm, username string) (int64, bool, error) {
	var id int64
	switch e := db.QueryRow(`select id from logins where signon_realm=? and username_value=?`,
		signonRealm, username).Scan(&id); e {
	case sql.ErrNoRows:
		return 0, false, nil
	case nil:
		return id, true, nil
	default:
		return 0, false, e
	}
}

// PatchPassword rewrites only date_created, date_last_used and times_used of one login, to the fake's
// invented usage shape, and touches nothing else -- above all not password_value, so the browser's own
// encryption stays intact and the credential still autofills. A never-used fake (timesUsed == 0) keeps
// date_last_used = 0, so no store shows it as freshly used. It is an error if the row is not there.
func PatchPassword(db *sql.DB, id int64, created, lastUsed time.Time, timesUsed int) error {
	last := int64(0)
	if timesUsed > 0 {
		last = ToChrome(lastUsed)
	}
	res, err := db.Exec(`update logins set date_created=?, date_last_used=?, times_used=? where id=?`,
		ToChrome(created), last, timesUsed, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return fmt.Errorf("store: PatchPassword matched %d rows for id %d, want 1", n, id)
	}
	return nil
}

// RemovePassword deletes a planted login by its native handle, undoing a plant and leaving everything
// else in the store exactly as it was. Returns the number of rows removed.
func RemovePassword(db *sql.DB, id int64) (int64, error) {
	res, err := db.Exec(`delete from logins where id=?`, id)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
