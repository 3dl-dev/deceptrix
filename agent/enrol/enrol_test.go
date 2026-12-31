package enrol

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"deceptrix/agent/fit"

	"golang.org/x/crypto/scrypt"
)

// Cross-implementation known-answer pin for the scrypt hash (CONTRACTS §2, A+B). The password alarm depends
// on the agent's enrolled hash verifying against the controller's Python site: if the two scrypt
// implementations ever disagreed on the hash string, a harvested-and-submitted fake password would silently
// fail to raise the login alarm -- the password-path twin of the ESESSIONID cookie-name no-op. The vector
// is from Python's hashlib.scrypt(pw, salt=bytes(range(16)), n=16384, r=8, p=1, dklen=32), standard base64.
func TestScryptInteropKnownAnswer(t *testing.T) {
	const (
		pw      = "fake-pw-interop-vector"
		saltB64 = "AAECAwQFBgcICQoLDA0ODw=="
		dkB64   = "MKKHMOLZ5Yd1ca9UDB0CmY62GQ73STtCiUYzoOVVqEI="
		pyHash  = "scrypt$16384$8$1$" + saltB64 + "$" + dkB64
	)
	// Python -> Go: a hash the controller's Python emits must verify here.
	if ok, err := ScryptVerify(pyHash, pw); err != nil || !ok {
		t.Fatalf("Go did not verify the Python-produced hash: ok=%v err=%v", ok, err)
	}
	if ok, _ := ScryptVerify(pyHash, "wrong"); ok {
		t.Error("Go verified the Python hash against the wrong password")
	}
	// Go -> Python: our KDF + encoding reproduces Python's dk byte-for-byte for the same salt, so a Go hash
	// with that salt is the identical string the Python side produces and accepts.
	salt, _ := base64.StdEncoding.DecodeString(saltB64)
	dk, err := scrypt.Key([]byte(pw), salt, scryptN, scryptR, scryptP, scryptDK)
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.StdEncoding.EncodeToString(dk); got != dkB64 {
		t.Errorf("Go scrypt dk = %q, want Python's %q", got, dkB64)
	}
}

func TestScryptHashVerifyRoundTrip(t *testing.T) {
	h, err := ScryptHash("a-random-fake-password")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := ScryptVerify(h, "a-random-fake-password")
	if err != nil || !ok {
		t.Fatalf("verify correct password: ok=%v err=%v", ok, err)
	}
	if ok, _ := ScryptVerify(h, "wrong"); ok {
		t.Error("verify accepted the wrong password")
	}
	// two hashes of the same password differ (fresh salt) but both verify.
	h2, _ := ScryptHash("a-random-fake-password")
	if h == h2 {
		t.Error("two hashes of the same password are identical; salt is not fresh")
	}
	if ok, _ := ScryptVerify(h2, "a-random-fake-password"); !ok {
		t.Error("second hash did not verify")
	}
}

func TestScryptHashFormat(t *testing.T) {
	h, _ := ScryptHash("x")
	// scrypt$16384$8$1$<salt>$<dk>
	if n := len(splitDollar(h)); n != 6 {
		t.Fatalf("hash has %d fields, want 6: %q", n, h)
	}
	if ok, _ := ScryptVerify("not$a$valid$hash", "x"); ok {
		t.Error("malformed hash verified")
	}
	if _, err := ScryptVerify("bad", "x"); err == nil {
		t.Error("malformed hash should error")
	}
}

func splitDollar(s string) []string {
	var out []string
	cur := ""
	for _, c := range s {
		if c == '$' {
			out = append(out, cur)
			cur = ""
		} else {
			cur += string(c)
		}
	}
	return append(out, cur)
}

var now = time.Date(2026, 12, 26, 20, 0, 0, 0, time.UTC)

// Build enrols a salted hash for password/credential_manager fakes (never the plaintext), and no
// password at all for cookie fakes. The returned secrets map holds the plaintext for planting.
func TestBuildHashOnlyAndCookieNoPassword(t *testing.T) {
	specs := []PlantSpec{
		{Store: "passwords", Service: "git.corp", User: "sam", Record: fit.Record{CreatedAt: now.AddDate(0, 0, -100), LastUsed: now.AddDate(0, 0, -2), TimesUsed: 9}},
		{Store: "credential_manager", Service: "vpn.corp", User: "sam", Record: fit.Record{CreatedAt: now.AddDate(0, 0, -50), LastUsed: now.AddDate(0, 0, -1), TimesUsed: 3}},
		{Store: "cookies", Service: "mail.corp", User: "sam", Record: fit.Record{CreatedAt: now.AddDate(0, 0, -30), LastUsed: now.AddDate(0, 0, -1), TimesUsed: 5}},
	}
	e, secrets, err := Build("LT-1", "sam", specs)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Fakes) != 3 {
		t.Fatalf("got %d fakes, want 3", len(e.Fakes))
	}
	byStore := map[string]Fake{}
	for _, f := range e.Fakes {
		byStore[f.Store] = f
	}
	// password + credential_manager: a hash that verifies the retained plaintext, and no plaintext enrolled.
	for _, store := range []string{"passwords", "credential_manager"} {
		f := byStore[store]
		if f.PasswordHash == "" {
			t.Errorf("%s fake has no password_hash", store)
		}
		pw, ok := secrets[f.ID]
		if !ok {
			t.Errorf("%s fake has no retained plaintext to plant", store)
		}
		if ok, _ := ScryptVerify(f.PasswordHash, pw); !ok {
			t.Errorf("%s fake: enrolled hash does not verify its own plaintext", store)
		}
	}
	// cookie: no password_hash, no retained secret (its token comes from the controller).
	c := byStore["cookies"]
	if c.PasswordHash != "" {
		t.Error("cookie fake must carry no password_hash")
	}
	if _, ok := secrets[c.ID]; ok {
		t.Error("cookie fake must have no retained password secret")
	}
}

// A never-used fake enrols last_used = null (CONTRACTS §1); a used one carries its last_used.
func TestBuildNeverUsedLastUsedNull(t *testing.T) {
	created := now.AddDate(0, 0, -200)
	specs := []PlantSpec{
		{Store: "cookies", Service: "a", User: "u", Record: fit.Record{CreatedAt: created, LastUsed: created, TimesUsed: 0}},
		{Store: "cookies", Service: "b", User: "u", Record: fit.Record{CreatedAt: created, LastUsed: now, TimesUsed: 4}},
	}
	e, _, err := Build("LT-1", "u", specs)
	if err != nil {
		t.Fatal(err)
	}
	if e.Fakes[0].LastUsed != nil {
		t.Errorf("never-used fake: last_used = %v, want null", e.Fakes[0].LastUsed)
	}
	if e.Fakes[1].LastUsed == nil || !e.Fakes[1].LastUsed.Equal(now) {
		t.Errorf("used fake: last_used = %v, want %s", e.Fakes[1].LastUsed, now)
	}
}

// The /enrol POST body is exactly CONTRACTS §2: each fake serializes to {id, store, service, user,
// password_hash?} and NOTHING else. The usage shape (created_at/last_used/times_used) is plant-local --
// the agent writes it into the store row -- and must not travel to the controller, which needs it for no
// function. The dates stay as internal Go fields for the plant step; they just don't serialize.
func TestEnrolmentWireOmitsTimestamps(t *testing.T) {
	specs := []PlantSpec{
		{Store: "passwords", Service: "git.corp", User: "sam", Record: fit.Record{CreatedAt: now.AddDate(0, 0, -100), LastUsed: now.AddDate(0, 0, -2), TimesUsed: 9}},
		{Store: "cookies", Service: "mail.corp", User: "sam", Record: fit.Record{CreatedAt: now.AddDate(0, 0, -30), LastUsed: now.AddDate(0, 0, -1), TimesUsed: 5}},
	}
	e, _, err := Build("LT-1", "sam", specs)
	if err != nil {
		t.Fatal(err)
	}
	// the dates are still available as Go fields for the plant step.
	if e.Fakes[0].CreatedAt.IsZero() || e.Fakes[0].TimesUsed != 9 {
		t.Error("plant-local usage shape must remain on the Go struct")
	}

	blob, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var round struct {
		Fakes []map[string]json.RawMessage `json:"fakes"`
	}
	if err := json.Unmarshal(blob, &round); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"id": true, "store": true, "service": true, "user": true, "password_hash": true}
	for i, f := range round.Fakes {
		for _, must := range []string{"id", "store", "service", "user"} {
			if _, ok := f[must]; !ok {
				t.Errorf("fake %d wire missing required %q", i, must)
			}
		}
		for k := range f {
			if !allowed[k] {
				t.Errorf("fake %d wire carries forbidden field %q (§2 is minimal; %s)", i, k, string(blob))
			}
		}
	}
	// cookie fake carries no password_hash on the wire.
	if _, ok := round.Fakes[1]["password_hash"]; ok {
		t.Error("cookie fake must carry no password_hash on the wire")
	}
}

// Minted ids are unique.
func TestBuildMintsUniqueIDs(t *testing.T) {
	specs := make([]PlantSpec, 200)
	for i := range specs {
		specs[i] = PlantSpec{Store: "cookies", Service: "s", User: "u", Record: fit.Record{CreatedAt: now, LastUsed: now, TimesUsed: 1}}
	}
	e, _, _ := Build("LT-1", "u", specs)
	seen := map[string]bool{}
	for _, f := range e.Fakes {
		if seen[f.ID] {
			t.Fatalf("duplicate minted id %s", f.ID)
		}
		seen[f.ID] = true
	}
}
