package store

import (
	"database/sql"
	"encoding/binary"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// PasswordPlant is one fake saved login to write into an Edge password store. The password is plaintext
// here; it is encrypted into a "v10" blob with the browser's own key and the plaintext is not kept.
type PasswordPlant struct {
	OriginURL   string // origin_url and action_url, e.g. https://mail.corp/login
	SignonRealm string // e.g. https://mail.corp/
	Username    string
	Password    string // plaintext; encrypted here, then the caller discards it
	UserField   string // the form's username field name (username_element)
	PassField   string // the form's password field name (password_element)
	Created     time.Time
	LastUsed    time.Time // the login's last use; ignored when TimesUsed is 0
	TimesUsed   int
}

var emptyList = []byte{0, 0, 0, 0}

func u32(n int) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, uint32(n))
	return b
}

// pwText is Edge's length-prefixed field: a 4-byte count, the bytes, then zero padding up to a 4-byte
// boundary. count is the logical length Edge records (characters for text, bytes for a raw tag).
func pwText(data []byte, count int) []byte {
	out := append(u32(count), data...)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	return out
}

func utf16le(s string) []byte {
	b := make([]byte, 0, len(s)*2)
	for _, r := range utf16.Encode([]rune(s)) {
		x := make([]byte, 2)
		binary.LittleEndian.PutUint16(x, r)
		b = append(b, x...)
	}
	return b
}

// fieldEnd is what Edge stores for a plain form field after its name and type: no hints or limits,
// visible and enabled (passwords.py FIELD_END).
func fieldEnd() []byte {
	vals := []uint32{0, 0xFFFFFFFF, 0, 0, 0, 1, 1, 1, 2, 0, 0, 0, 5, 0, 0, 0}
	b := make([]byte, 0, len(vals)*4)
	for _, v := range vals {
		x := make([]byte, 4)
		binary.LittleEndian.PutUint32(x, v)
		b = append(b, x...)
	}
	return b
}

// formData builds Edge's serialized form metadata for a login (the form_data blob), byte-for-byte as
// passwords.form_data does: the submit URL twice, then the username (text) and password fields.
func formData(url, userField, passField string) []byte {
	address := pwText([]byte(url), utf8.RuneCountInString(url))
	out := append(u32(8), u32(0)...)
	out = append(out, address...)
	out = append(out, address...)
	out = append(out, u32(2)...)
	for _, f := range []struct{ name, kind string }{{userField, "text"}, {passField, "password"}} {
		out = append(out, u32(10)...)
		out = append(out, u32(0)...)
		out = append(out, pwText(utf16le(f.name), utf8.RuneCountInString(f.name))...)
		out = append(out, emptyList...)
		out = append(out, pwText([]byte(f.kind), len(f.kind))...)
		out = append(out, fieldEnd()...)
	}
	out = append(out, pwText([]byte("null"), 4)...)
	return append(u32(len(out)), out...)
}

// PlantPassword writes one fake login into an Edge password DB by inserting the row directly, the same
// way the generator writes a saved login (passwords.write) and the same v10/AES-GCM path the cookie plant
// uses -- which is harvestable live (K3). It deliberately writes ONLY the logins row: it does NOT touch
// Edge's `breached` table (a customer-visible breach warning would annoy the person and flag the login --
// Principle 6), and it does not add the logins_edge_extended companion row (added only if a test machine
// shows it is needed for the login to appear AND that it is silent). date_last_used stays 0 for a
// never-used fake. Returns the row's native handle (id).
func PlantPassword(db *sql.DB, key []byte, p PasswordPlant) (int64, error) {
	enc, err := V10(key, p.Password)
	if err != nil {
		return 0, err
	}
	created := ToChrome(p.Created)
	lastUsed := int64(0)
	if p.TimesUsed > 0 {
		lastUsed = ToChrome(p.LastUsed)
	}
	res, err := db.Exec(`insert into logins
		(origin_url, action_url, username_element, username_value, password_element, password_value,
		 submit_element, signon_realm, date_created, blacklisted_by_user, scheme, password_type, times_used,
		 form_data, display_name, icon_url, federation_url, skip_zero_click, generation_upload_status,
		 possible_username_pairs, date_last_used, moving_blocked_for, date_password_modified, sender_email,
		 sender_name, date_received, sharing_notification_displayed, keychain_identifier,
		 sender_profile_image_url, date_last_filled, actor_login_approved)
		values (?,?,?,?,?,?, '',?,?,0,0,0,?, ?,'','','',0,0, ?,?,?,?,'', '',0,0,?, '',0,0)`,
		p.OriginURL, p.OriginURL, p.UserField, p.Username, p.PassField, enc,
		p.SignonRealm, created, p.TimesUsed,
		formData(p.OriginURL, p.UserField, p.PassField), emptyList, lastUsed, emptyList, created, []byte{})
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}
