package enrol

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"time"

	"deceptrix/agent/fit"
)

// PlantSpec is one fake the agent intends to plant: which store, its service and username (the semantic
// side, decided by the caller), and the fitted usage shape.
type PlantSpec struct {
	Store   string // "passwords" | "cookies" | "credential_manager"
	Service string
	User    string
	Record  fit.Record
	// CookieName is the cookie's own name for a cookie fake (the site's seeded name, e.g. the value of
	// stores.session_cookie's saved.site.cookie). Empty for non-cookie fakes. Plant-local; never enrolled.
	CookieName string
	// The login form metadata for a password fake (mirrors the generator's passwords.write). Empty for
	// non-password fakes. Plant-local; never enrolled.
	OriginURL   string // origin_url / action_url, e.g. https://mail.corp/users/sign_in
	SignonRealm string // signon_realm, e.g. https://mail.corp/
	UserField   string // username form field name (username_element)
	PassField   string // password form field name (password_element)
}

// Fake is one fake as enrolled with the controller (CONTRACTS §2). The wire form is deliberately minimal:
// only {id, store, service, user, password_hash?}. password_hash is present only for password and
// Credential Manager fakes; a cookie fake has none (its token is seed-derived and returned by the
// controller). The usage shape (CreatedAt/LastUsed/TimesUsed) is plant-local -- the agent writes it into
// the store row and it lives there -- so it stays on the Go struct for the plant step but never serializes
// to the controller, which needs it for no function. LastUsed is nil when the fake is never used.
type Fake struct {
	ID           string     `json:"id"`
	Store        string     `json:"store"`
	Service      string     `json:"service"`
	User         string     `json:"user"`
	CreatedAt    time.Time  `json:"-"`
	LastUsed     *time.Time `json:"-"`
	TimesUsed    int        `json:"-"`
	CookieName   string     `json:"-"` // plant-local: the row's cookie name for a cookie fake
	OriginURL    string     `json:"-"` // plant-local: login form metadata for a password fake
	SignonRealm  string     `json:"-"`
	UserField    string     `json:"-"`
	PassField    string     `json:"-"`
	PasswordHash string     `json:"password_hash,omitempty"`
}

// Enrolment is the message the agent sends the controller once per planting.
type Enrolment struct {
	Laptop string `json:"laptop"`
	User   string `json:"user"`
	Fakes  []Fake `json:"fakes"`
}

const (
	passwordStore = "passwords"
	credManStore  = "credential_manager"
	cookieStore   = "cookies"
)

// newID mints a random native-agnostic id for a fake. The agent mints it first and enrols it (§1/§2);
// the controller never mints it.
func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// randomPassword mints a strong random password locally, never derived from the seed, so the agent holds
// no seed-derived secret. The plaintext is kept only until the fake is planted, then discarded.
func randomPassword() string {
	b := make([]byte, 18)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Build assembles the enrolment payload from the fakes to plant. For a password or Credential Manager
// fake it mints a random password and enrols only its scrypt hash; a cookie fake carries no password.
// It returns the enrolment to send and a secrets map id->plaintext the agent keeps ONLY until it has
// planted each fake, then discards. Cookie tokens are not here: the controller returns them on accept.
func Build(laptop, user string, specs []PlantSpec) (Enrolment, map[string]string, error) {
	fakes := make([]Fake, 0, len(specs))
	secrets := make(map[string]string)
	for _, s := range specs {
		f := Fake{
			ID:          newID(),
			Store:       s.Store,
			Service:     s.Service,
			User:        s.User,
			CreatedAt:   s.Record.CreatedAt,
			TimesUsed:   s.Record.TimesUsed,
			CookieName:  s.CookieName,
			OriginURL:   s.OriginURL,
			SignonRealm: s.SignonRealm,
			UserField:   s.UserField,
			PassField:   s.PassField,
		}
		if s.Record.TimesUsed > 0 {
			lu := s.Record.LastUsed
			f.LastUsed = &lu
		}
		if s.Store == passwordStore || s.Store == credManStore {
			pw := randomPassword()
			h, err := ScryptHash(pw)
			if err != nil {
				return Enrolment{}, nil, err
			}
			f.PasswordHash = h
			secrets[f.ID] = pw
		}
		fakes = append(fakes, f)
	}
	return Enrolment{Laptop: laptop, User: user, Fakes: fakes}, secrets, nil
}
