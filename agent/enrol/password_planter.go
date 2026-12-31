package enrol

import (
	"database/sql"
	"fmt"
	"strconv"
	"time"

	"deceptrix/agent/store"
)

// PasswordWriter plants a fake saved login into an Edge Login Data database, the real writer behind the
// driver's password step. It wraps store.PlantPassword, which writes ONLY the logins row (v10-encrypted
// password under the browser's own key, form_data byte-for-byte the generator's) and deliberately not the
// `breached` table or the logins_edge_extended companion row. The plaintext password is minted by Build,
// carried only to here, and discarded after planting.
type PasswordWriter struct {
	DB  *sql.DB
	Key []byte // the browser's OSCrypt key; never leaves the machine
}

// PlantPassword writes the login and returns its row number as the opaque handle (decimal text).
func (w *PasswordWriter) PlantPassword(f Fake, password string) (string, error) {
	if f.OriginURL == "" || f.SignonRealm == "" {
		return "", fmt.Errorf("password fake is missing its login form metadata (origin_url / signon_realm)")
	}
	last := time.Time{}
	if f.LastUsed != nil {
		last = *f.LastUsed
	}
	rowid, err := store.PlantPassword(w.DB, w.Key, store.PasswordPlant{
		OriginURL:   f.OriginURL,
		SignonRealm: f.SignonRealm,
		Username:    f.User,
		Password:    password,
		UserField:   f.UserField,
		PassField:   f.PassField,
		Created:     f.CreatedAt,
		LastUsed:    last, // ignored by the writer when TimesUsed == 0
		TimesUsed:   f.TimesUsed,
	})
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(rowid, 10), nil
}

// Remove deletes the planted login by the handle PlantPassword returned, touching only our own row.
func (w *PasswordWriter) Remove(f Fake, handle string) error {
	id, err := strconv.ParseInt(handle, 10, 64)
	if err != nil {
		return fmt.Errorf("bad password handle %q: %w", handle, err)
	}
	_, err = store.RemovePassword(w.DB, id)
	return err
}
