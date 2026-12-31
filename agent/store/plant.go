package store

import (
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"errors"
	"time"
)

// CookiePlant is one fake session cookie to plant: its host and name, the plaintext token the detector
// will recognize, the invented creation time (taken from the login record, never "now"), and how long
// until it expires (0 means the default 14 days). Everything a never-used fake needs stays never-used.
type CookiePlant struct {
	Host     string
	Name     string
	Token    string
	Created  time.Time
	Lifetime time.Duration
}

// The fixed column values every planted cookie shares (path '/', first-party, secure http-only, 14-day
// persistent). PlantCookie finds any existing plant of (host, name) on this tuple and updates it in place,
// so a re-plant keeps the row's rowid (the native handle) stable rather than churning it.
const cookieInsert = `insert into cookies
	(creation_utc, host_key, top_frame_site_key, name, value, encrypted_value, path, expires_utc,
	 is_secure, is_httponly, last_access_utc, has_expires, is_persistent, priority, samesite,
	 source_scheme, source_port, last_update_utc, source_type, has_cross_site_ancestor)
	values (?,?,'',?, '', ?, '/', ?, 1,1,?,1,1,1,1,2,443,?,1,0)`

// findOurs matches the single row a plant of (host, name) owns: our plants fix path, scheme, port,
// top-frame and ancestor, so this tuple identifies our own row without touching a person's cookie.
const findOurs = `select rowid from cookies where host_key=? and name=? and path='/'
	and top_frame_site_key='' and has_cross_site_ancestor=0 and source_scheme=2 and source_port=443`

// FromV10 reverses V10: it decrypts an Edge/Chromium "v10" cookie blob under the OSCrypt key. A planted
// fake is matched by the token it DECRYPTS to, never by its blob bytes -- V10 uses a fresh random nonce
// each call, so two encryptions of the same token differ byte-for-byte but decrypt to the same value.
func FromV10(key, blob []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(blob) < 3+ns || string(blob[:3]) != "v10" {
		return "", errors.New("store: not a v10 cookie blob")
	}
	pt, err := gcm.Open(nil, blob[3:3+ns], blob[3+ns:], nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// PlantCookie writes (or refreshes) one fake session cookie into an Edge Cookies DB, v10-encrypted under
// the caller's OSCrypt key (DPAPI-unprotected on Windows, a test key on Linux; it never leaves the
// machine). A re-plant of (host, name) is found and updated in place, so it is idempotent and keeps the
// row's native handle (rowid) stable. That rowid is returned; the agent records it so a later survey
// subtracts our fake, and so remove/check act on exactly our row, without keeping a list of its own.
func PlantCookie(db *sql.DB, key []byte, c CookiePlant) (int64, error) {
	enc, err := V10(key, c.Token)
	if err != nil {
		return 0, err
	}
	created := ToChrome(c.Created)
	life := c.Lifetime
	if life == 0 {
		life = 14 * 24 * time.Hour
	}
	expires := created + int64(life/time.Microsecond)

	var id int64
	switch e := db.QueryRow(findOurs, c.Host, c.Name).Scan(&id); e {
	case nil: // already planted: refresh in place, keeping the rowid (the native handle) stable
		if _, err := db.Exec(`update cookies set encrypted_value=?, creation_utc=?, expires_utc=?,
			last_access_utc=?, last_update_utc=? where rowid=?`, enc, created, expires, created, created, id); err != nil {
			return 0, err
		}
		return id, nil
	case sql.ErrNoRows:
		res, err := db.Exec(cookieInsert, created, c.Host, c.Name, enc, expires, created, created)
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	default:
		return 0, e
	}
}

// PatchCookie refreshes a planted cookie's usage in place: it moves last_access and expires forward (so a
// cookie near expiry stays live and does not go stale), leaving the encrypted token AND the original
// creation_utc untouched -- the cookie's value is still the same seed-derived decoy, it was simply used
// again. The agent holds no secret, so this is how a refresh works without re-encrypting anything: the
// token already sits in the row. It is an error if the row is not there. Mirrors PatchPassword.
func PatchCookie(db *sql.DB, id int64, lastAccess, expires time.Time) error {
	res, err := db.Exec(`update cookies set last_access_utc=?, expires_utc=?, last_update_utc=? where rowid=?`,
		ToChrome(lastAccess), ToChrome(expires), ToChrome(lastAccess), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return errors.New("store: PatchCookie did not match exactly one row")
	}
	return nil
}

// RemoveCookie deletes a planted cookie by the native handle (rowid) PlantCookie returned, undoing a plant
// and leaving everything else exactly as it was. Keying on the rowid, not (host, name), means a person's
// real cookie that shares host and name but differs in path/scheme/port -- a distinct row under the
// cookies unique index -- is never touched. Returns the number of rows removed (0 if it was not there).
func RemoveCookie(db *sql.DB, id int64) (int64, error) {
	res, err := db.Exec(`delete from cookies where rowid=?`, id)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// CheckCookie reports whether the planted cookie with the given native handle (rowid) is present and, if
// so, the token it decrypts to. It changes nothing, and proves our own row survived intact -- never a
// colliding (host, name) row the person owns -- by its decrypted value.
func CheckCookie(db *sql.DB, key []byte, id int64) (token string, present bool, err error) {
	var enc []byte
	switch e := db.QueryRow(`select encrypted_value from cookies where rowid=?`, id).Scan(&enc); e {
	case sql.ErrNoRows:
		return "", false, nil
	case nil:
	default:
		return "", false, e
	}
	tok, e := FromV10(key, enc)
	if e != nil {
		return "", true, e
	}
	return tok, true, nil
}
