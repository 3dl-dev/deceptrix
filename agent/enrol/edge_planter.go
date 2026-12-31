package enrol

import (
	"database/sql"
	"fmt"
	"strconv"
	"time"

	"deceptrix/agent/store"
)

// EdgePlanter is the real agent-side Planter for Microsoft Edge on the machine, the one the driver uses in
// a live run. For the first live run it plants the COOKIE path, which is fully settled: store.PlantCookie,
// proven harvestable live in K3.
//
// The password path is wired (PasswordWriter -> store.PlantPassword, writes ONLY the logins row, tested) but
// GATED OFF by default: PasswordLive stays false until a test-machine run validates that a directly-inserted
// login is harvested, appears/autofills without the companion row we skip, and shows nothing to the user.
// Until then PlantPassword refuses, so a batch with a password fake fails loudly here and the driver rolls
// it back rather than planting something unvalidated onto a customer's machine. Flip PasswordLive (and set
// Passwords) only after that run. The Credential Manager path (Windows CredWrite) is not built and refuses.
type EdgePlanter struct {
	Cookies      *CookieWriter
	Passwords    *PasswordWriter // nil until the password path is wired for a run
	PasswordLive bool            // false until a test machine validates the direct-insert login plant
}

// NewEdgePlanter builds the planter around an open Edge Cookies database and the browser's OSCrypt key, with
// the password path off. The key never leaves the machine. To enable passwords after validation, set
// Passwords (a PasswordWriter over the Login Data DB) and PasswordLive = true.
func NewEdgePlanter(cookiesDB *sql.DB, key []byte) *EdgePlanter {
	return &EdgePlanter{Cookies: &CookieWriter{DB: cookiesDB, Key: key}}
}

func (p *EdgePlanter) PlantCookie(f Fake, token string) (string, error) {
	return p.Cookies.PlantCookie(f, token)
}

func (p *EdgePlanter) PlantPassword(f Fake, password string) (string, error) {
	if !p.PasswordLive || p.Passwords == nil {
		return "", fmt.Errorf("password plant not enabled for a live run yet: " +
			"pending test-machine validation that a directly-inserted login is harvested, appears/autofills " +
			"without the companion row we skip, and shows nothing to the user")
	}
	return p.Passwords.PlantPassword(f, password)
}

func (p *EdgePlanter) PlantCredential(f Fake, password string) (string, error) {
	return "", fmt.Errorf("credential manager plant not built: Windows CredWrite writer is pending")
}

// RefreshFake keeps a planted fake current by patching the dates of the row at handle in place, keeping the
// encrypted value. The cookie path is live (store.PatchCookie: move last_access + expires forward, keep the
// token and the original creation). Password refresh is gated with the password plant -- it can only act on
// a login the password path planted, and that path stays off until a test machine validates it.
func (p *EdgePlanter) RefreshFake(storeName string, handle string, lastUsed time.Time) error {
	id, err := strconv.ParseInt(handle, 10, 64)
	if err != nil {
		return fmt.Errorf("bad handle %q: %w", handle, err)
	}
	switch storeName {
	case cookieStore:
		return store.PatchCookie(p.Cookies.DB, id, lastUsed, lastUsed.Add(cookieLifetime))
	case passwordStore:
		return fmt.Errorf("password refresh is gated until the password path is live on a test machine")
	default:
		return fmt.Errorf("cannot refresh unknown store %q", storeName)
	}
}

// Remove takes back a planted fake by its handle. Only the cookie path plants, so only it removes; a
// password or credential fake never reaches here (its plant errors first), but we dispatch on the store so
// the behaviour is explicit rather than silent.
func (p *EdgePlanter) Remove(f Fake, handle string) error {
	switch f.Store {
	case cookieStore:
		return p.Cookies.Remove(f, handle)
	case passwordStore:
		if p.Passwords == nil {
			return fmt.Errorf("nothing to remove: password path is not wired")
		}
		return p.Passwords.Remove(f, handle)
	default:
		return fmt.Errorf("nothing to remove for store %q (it is not planted in a live run)", f.Store)
	}
}
