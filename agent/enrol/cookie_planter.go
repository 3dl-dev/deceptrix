package enrol

import (
	"database/sql"
	"fmt"
	"strconv"

	"deceptrix/agent/store"
)

// CookieWriter plants a fake session cookie into an Edge Cookies database, the real writer behind the
// driver's cookie step. It mirrors the Python session-cookie projection (stores.session_cookie): the row's
// host is the service, its name is the site's own cookie name, its value is the decoy token the controller
// returned, and its creation/last-access time is the session's last-use with the default 14-day life
// (SESSION_LIFETIME). A fake with no used session (never used) has no live cookie to carry, as in Python.
type CookieWriter struct {
	DB  *sql.DB
	Key []byte // the browser's OSCrypt key; never leaves the machine
}

// PlantCookie writes the cookie and returns its row number as the opaque handle (decimal text).
func (w *CookieWriter) PlantCookie(f Fake, token string) (string, error) {
	if f.LastUsed == nil {
		return "", fmt.Errorf("a session cookie needs a used login, but this fake was never used")
	}
	if f.CookieName == "" {
		return "", fmt.Errorf("cookie fake has no cookie name to write")
	}
	rowid, err := store.PlantCookie(w.DB, w.Key, store.CookiePlant{
		Host:    f.Service,
		Name:    f.CookieName,
		Token:   token,
		Created: *f.LastUsed, // Lifetime left 0 -> store's 14-day default == Python SESSION_LIFETIME
	})
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(rowid, 10), nil
}

// Remove deletes the planted cookie by the handle PlantCookie returned, touching only our own row.
func (w *CookieWriter) Remove(f Fake, handle string) error {
	id, err := strconv.ParseInt(handle, 10, 64)
	if err != nil {
		return fmt.Errorf("bad cookie handle %q: %w", handle, err)
	}
	_, err = store.RemoveCookie(w.DB, id)
	return err
}
