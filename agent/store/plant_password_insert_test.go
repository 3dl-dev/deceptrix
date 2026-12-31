package store

import (
	"encoding/hex"
	"testing"
	"time"
)

// formData must be byte-for-byte what the Python generator (passwords.form_data) writes, so a planted
// login's form metadata is indistinguishable from a real one. Reference captured from the Python writer
// for ("https://mail.corp/login", "username", "password").
func TestFormDataMatchesPythonReference(t *testing.T) {
	const want = "2001000008000000000000001700000068747470733a2f2f6d61696c2e636f72702f6c6f67696e001700000068747470733a2f2f6d61696c2e636f72702f6c6f67696e00020000000a000000000000000800000075007300650072006e0061006d00650000000000040000007465787400000000ffffffff00000000000000000000000001000000010000000100000002000000000000000000000000000000050000000000000000000000000000000a0000000000000008000000700061007300730077006f0072006400000000000800000070617373776f726400000000ffffffff0000000000000000000000000100000001000000010000000200000000000000000000000000000005000000000000000000000000000000040000006e756c6c"
	got := hex.EncodeToString(formData("https://mail.corp/login", "username", "password"))
	if got != want {
		t.Errorf("form_data mismatch:\n got %s\nwant %s", got, want)
	}
}

// A planted login is a harvestable, decryptable row: the attacker's tool reads origin/username/realm and
// decrypts password_value to the plaintext; the invented dates and count are on the row; form_data is set;
// and no breach row is written (that table is left untouched -- it isn't even created here).
func TestPlantPasswordInsertsHarvestableRow(t *testing.T) {
	db, _ := loginsDB(t)
	created := time.Date(2026, 9, 1, 8, 0, 0, 0, time.UTC)
	last := time.Date(2026, 12, 20, 17, 30, 0, 0, time.UTC)
	id, err := PlantPassword(db, testKey, PasswordPlant{
		OriginURL: "https://mail.corp/login", SignonRealm: "https://mail.corp/",
		Username: "ana.keller", Password: "r4nd0m-minted-pw", UserField: "username", PassField: "password",
		Created: created, LastUsed: last, TimesUsed: 7,
	})
	if err != nil {
		t.Fatal(err)
	}

	var origin, user, realm string
	var times int
	var dateCreated, dateLast int64
	var encPw, form []byte
	err = db.QueryRow(`select origin_url, username_value, signon_realm, times_used, date_created,
		date_last_used, password_value, form_data from logins where id=?`, id).
		Scan(&origin, &user, &realm, &times, &dateCreated, &dateLast, &encPw, &form)
	if err != nil {
		t.Fatal(err)
	}
	if origin != "https://mail.corp/login" || user != "ana.keller" || realm != "https://mail.corp/" {
		t.Errorf("row fields: origin=%q user=%q realm=%q", origin, user, realm)
	}
	if times != 7 || dateCreated != ToChrome(created) || dateLast != ToChrome(last) {
		t.Errorf("times=%d created=%d(want %d) last=%d(want %d)", times, dateCreated, ToChrome(created), dateLast, ToChrome(last))
	}
	if len(form) == 0 {
		t.Error("form_data not written")
	}
	pw, err := FromV10(testKey, encPw)
	if err != nil || pw != "r4nd0m-minted-pw" {
		t.Errorf("password decrypts to %q err=%v, want r4nd0m-minted-pw", pw, err)
	}

	// found and removed by the existing handle-based helpers.
	if fid, ok, _ := FindPassword(db, "https://mail.corp/", "ana.keller"); !ok || fid != id {
		t.Errorf("FindPassword got id=%d ok=%v, want %d", fid, ok, id)
	}
	if n, err := RemovePassword(db, id); err != nil || n != 1 {
		t.Errorf("remove: n=%d err=%v, want 1", n, err)
	}
}

// A never-used fake keeps date_last_used = 0, so no store shows it freshly used.
func TestPlantPasswordNeverUsedHasZeroLastUsed(t *testing.T) {
	db, _ := loginsDB(t)
	created := time.Date(2026, 9, 1, 8, 0, 0, 0, time.UTC)
	id, err := PlantPassword(db, testKey, PasswordPlant{
		OriginURL: "https://vpn.corp/login", SignonRealm: "https://vpn.corp/", Username: "ana.keller",
		Password: "pw", UserField: "u", PassField: "p", Created: created, LastUsed: created, TimesUsed: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	var dateLast int64
	if err := db.QueryRow(`select date_last_used from logins where id=?`, id).Scan(&dateLast); err != nil {
		t.Fatal(err)
	}
	if dateLast != 0 {
		t.Errorf("never-used date_last_used = %d, want 0", dateLast)
	}
}
