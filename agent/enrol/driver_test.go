package enrol

import (
	"errors"
	"testing"

	"deceptrix/agent/fit"
)

// a fake controller the driver talks to in tests.
type stubAPI struct {
	accepted     Accepted
	enrolErr     error
	plantedErr   error
	plantedCall  map[string]string // handles the driver reported
	forgotten    []string
	plantedNamed bool
}

func (s *stubAPI) Enrol(Enrolment) (Accepted, error) { return s.accepted, s.enrolErr }
func (s *stubAPI) Planted(_, _ string, handles map[string]string) error {
	s.plantedNamed = true
	s.plantedCall = handles
	return s.plantedErr
}
func (s *stubAPI) Forget(ids []string) error { s.forgotten = ids; return nil }

// a fake machine that records what was planted and can be told to fail on a chosen store.
type stubPlanter struct {
	failOn        string               // store name to fail on, "" to never fail
	live          map[string]string    // id -> handle still planted
	removed       []string
	cookieNames   map[string]string    // id -> the cookie name the driver asked us to plant under
	passwordForms map[string]LoginForm // id -> the login form the driver asked us to plant under
}

func newStubPlanter(failOn string) *stubPlanter {
	return &stubPlanter{failOn: failOn, live: map[string]string{}, cookieNames: map[string]string{}, passwordForms: map[string]LoginForm{}}
}
func (p *stubPlanter) plant(f Fake, kind string) (string, error) {
	if kind == p.failOn {
		return "", errors.New("machine refused the plant")
	}
	h := "handle-" + f.ID
	p.live[f.ID] = h
	return h, nil
}
func (p *stubPlanter) PlantCookie(f Fake, token string) (string, error) {
	p.cookieNames[f.ID] = f.CookieName
	return p.plant(f, "cookie")
}
func (p *stubPlanter) PlantPassword(f Fake, pw string) (string, error) {
	p.passwordForms[f.ID] = LoginForm{f.OriginURL, f.SignonRealm, f.UserField, f.PassField}
	return p.plant(f, "password")
}
func (p *stubPlanter) PlantCredential(f Fake, pw string) (string, error) {
	return p.plant(f, "credential")
}
func (p *stubPlanter) Remove(f Fake, handle string) error {
	delete(p.live, f.ID)
	p.removed = append(p.removed, f.ID)
	return nil
}

func sampleBatch(t *testing.T) (Enrolment, map[string]string) {
	t.Helper()
	specs := []PlantSpec{
		{Store: "cookies", Service: "mail", User: "sam", CookieName: "sid", Record: fit.Record{CreatedAt: now.AddDate(0, 0, -30), LastUsed: now.AddDate(0, 0, -1), TimesUsed: 5}},
		{Store: "passwords", Service: "git", User: "sam", Record: fit.Record{CreatedAt: now.AddDate(0, 0, -100), LastUsed: now.AddDate(0, 0, -2), TimesUsed: 9}},
	}
	e, secrets, err := Build("laptop-1", "sam", specs)
	if err != nil {
		t.Fatal(err)
	}
	return e, secrets
}

// The happy path: controller accepts, both fakes are planted, and the handles are reported.
func TestPlantHappyPath(t *testing.T) {
	e, secrets := sampleBatch(t)
	cookieID := e.Fakes[0].ID
	api := &stubAPI{accepted: Accepted{Accepted: true, Tokens: map[string]string{cookieID: "decoy-token"}}}
	p := newStubPlanter("")

	handles, err := Plant(api, p, e, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if len(handles) != 2 {
		t.Fatalf("got %d handles, want 2", len(handles))
	}
	if !api.plantedNamed || len(api.plantedCall) != 2 {
		t.Errorf("controller was not told the two handles: %+v", api.plantedCall)
	}
	if len(api.forgotten) != 0 {
		t.Errorf("nothing should be forgotten on success, got %v", api.forgotten)
	}
}

// If the controller declines, nothing is planted and nothing is reported.
func TestPlantDeclinedPlantsNothing(t *testing.T) {
	e, secrets := sampleBatch(t)
	api := &stubAPI{accepted: Accepted{Accepted: false, Reason: "plaintext seen"}}
	p := newStubPlanter("")

	if _, err := Plant(api, p, e, secrets); err == nil {
		t.Fatal("a declined batch should be an error")
	}
	if len(p.live) != 0 || api.plantedNamed {
		t.Errorf("declined batch planted or reported something: live=%v reported=%v", p.live, api.plantedNamed)
	}
}

// If the answer to an enrolment is lost, the controller may hold fakes that were never planted, so it is told to
// forget them: otherwise the same logins would be refused on the next try.
func TestPlantForgetsWhenTheAnswerIsLost(t *testing.T) {
	e, secrets := sampleBatch(t)
	api := &stubAPI{enrolErr: errors.New("connection lost")}
	p := newStubPlanter("")
	if _, err := Plant(api, p, e, secrets); err == nil {
		t.Fatal("a lost answer should be an error")
	}
	if len(p.live) != 0 || len(api.forgotten) != len(e.Fakes) {
		t.Errorf("planted %v, forgot %v; want nothing planted and the batch forgotten", p.live, api.forgotten)
	}
}

// If one plant fails, the ones already planted are removed and the controller is told to forget the batch.
func TestPlantFailureRollsBackAndForgets(t *testing.T) {
	e, secrets := sampleBatch(t)
	cookieID := e.Fakes[0].ID
	api := &stubAPI{accepted: Accepted{Accepted: true, Tokens: map[string]string{cookieID: "decoy-token"}}}
	p := newStubPlanter("password") // the cookie plants, then the password fails

	if _, err := Plant(api, p, e, secrets); err == nil {
		t.Fatal("a failed plant should be an error")
	}
	if len(p.live) != 0 {
		t.Errorf("the already-planted cookie was not removed: %v", p.live)
	}
	if len(p.removed) != 1 || p.removed[0] != cookieID {
		t.Errorf("rollback removed %v, want just the cookie", p.removed)
	}
	if len(api.forgotten) != 2 {
		t.Errorf("controller was not told to forget the whole batch: %v", api.forgotten)
	}
	if api.plantedNamed {
		t.Error("handles should not be reported when a plant failed")
	}
}

// A cookie fake with no token back from the controller is a failure, rolled back like any other.
func TestPlantMissingCookieTokenFails(t *testing.T) {
	e, secrets := sampleBatch(t)
	api := &stubAPI{accepted: Accepted{Accepted: true, Tokens: map[string]string{}}} // no token for the cookie
	p := newStubPlanter("")
	if _, err := Plant(api, p, e, secrets); err == nil {
		t.Fatal("missing cookie token should be an error")
	}
}

// The controller's seed-derived cookie name is what gets planted, overriding any name on the spec -- so a
// stale or guessed spec name can never cause the ESESSIONID-style silent no-op the live run caught.
func TestPlantUsesControllerCookieName(t *testing.T) {
	specs := []PlantSpec{
		{Store: "cookies", Service: "mail", User: "sam", CookieName: "WRONG-GUESS",
			Record: fit.Record{CreatedAt: now.AddDate(0, 0, -30), LastUsed: now.AddDate(0, 0, -1), TimesUsed: 5}},
	}
	e, secrets, err := Build("laptop-1", "sam", specs)
	if err != nil {
		t.Fatal(err)
	}
	id := e.Fakes[0].ID
	api := &stubAPI{accepted: Accepted{Accepted: true,
		Cookies: map[string]CookieGrant{id: {Name: "session", Token: "decoy"}},
		Tokens:  map[string]string{id: "decoy"}, // deprecated alias populated alongside
	}}
	p := newStubPlanter("")
	if _, err := Plant(api, p, e, secrets); err != nil {
		t.Fatal(err)
	}
	if p.cookieNames[id] != "session" {
		t.Errorf("planted under %q, want the controller's %q (not the spec's WRONG-GUESS)", p.cookieNames[id], "session")
	}
}

// Backward-compat during the rollout: if the controller sends only the flat tokens{} (no nested cookies{}),
// the driver plants the token under the spec's own CookieName.
func TestPlantFallsBackToSpecCookieNameWhenControllerGivesNoName(t *testing.T) {
	e, secrets := sampleBatch(t) // cookie spec CookieName == "sid"
	id := e.Fakes[0].ID
	api := &stubAPI{accepted: Accepted{Accepted: true, Tokens: map[string]string{id: "decoy"}}}
	p := newStubPlanter("")
	if _, err := Plant(api, p, e, secrets); err != nil {
		t.Fatal(err)
	}
	if p.cookieNames[id] != "sid" {
		t.Errorf("planted under %q, want the spec fallback %q", p.cookieNames[id], "sid")
	}
}

// The controller's assembled login form is what the password fake is planted under, overriding any form on
// the spec -- the agent never assembles origin/realm itself (single source = the served site).
func TestPlantUsesControllerLoginForm(t *testing.T) {
	specs := []PlantSpec{
		{Store: "passwords", Service: "mail", User: "sam", OriginURL: "spec-wrong", SignonRealm: "spec-wrong",
			Record: fit.Record{CreatedAt: now.AddDate(0, 0, -100), LastUsed: now.AddDate(0, 0, -2), TimesUsed: 9}},
	}
	e, secrets, err := Build("laptop-1", "sam", specs)
	if err != nil {
		t.Fatal(err)
	}
	id := e.Fakes[0].ID
	want := LoginForm{"http://mail.corp/users/sign_in", "http://mail.corp/", "userid", "passwd"}
	api := &stubAPI{accepted: Accepted{Accepted: true, Logins: map[string]LoginForm{id: want}}}
	p := newStubPlanter("")
	if _, err := Plant(api, p, e, secrets); err != nil {
		t.Fatal(err)
	}
	if p.passwordForms[id] != want {
		t.Errorf("planted under %+v, want the controller's %+v (not the spec's)", p.passwordForms[id], want)
	}
}

// Backward-compat: with no login form from the controller, the password fake is planted under the spec's own
// form fields.
func TestPlantFallsBackToSpecLoginForm(t *testing.T) {
	specs := []PlantSpec{
		{Store: "passwords", Service: "mail", User: "sam", OriginURL: "http://spec/login", SignonRealm: "http://spec/",
			UserField: "u", PassField: "p",
			Record: fit.Record{CreatedAt: now.AddDate(0, 0, -100), LastUsed: now.AddDate(0, 0, -2), TimesUsed: 9}},
	}
	e, secrets, err := Build("laptop-1", "sam", specs)
	if err != nil {
		t.Fatal(err)
	}
	id := e.Fakes[0].ID
	api := &stubAPI{accepted: Accepted{Accepted: true}} // no Logins
	p := newStubPlanter("")
	if _, err := Plant(api, p, e, secrets); err != nil {
		t.Fatal(err)
	}
	if got := p.passwordForms[id]; got != (LoginForm{"http://spec/login", "http://spec/", "u", "p"}) {
		t.Errorf("planted under %+v, want the spec fallback", got)
	}
}

// If neither the controller nor the spec supplies a cookie name, planting fails (rolled back) rather than
// writing a nameless cookie.
func TestPlantFailsWhenNoCookieNameAnywhere(t *testing.T) {
	specs := []PlantSpec{
		{Store: "cookies", Service: "mail", User: "sam", // no CookieName
			Record: fit.Record{CreatedAt: now.AddDate(0, 0, -30), LastUsed: now.AddDate(0, 0, -1), TimesUsed: 5}},
	}
	e, secrets, err := Build("laptop-1", "sam", specs)
	if err != nil {
		t.Fatal(err)
	}
	id := e.Fakes[0].ID
	api := &stubAPI{accepted: Accepted{Accepted: true, Tokens: map[string]string{id: "decoy"}}} // token but no name
	p := newStubPlanter("")
	if _, err := Plant(api, p, e, secrets); err == nil {
		t.Fatal("a cookie with no name from controller or spec should be an error")
	}
	if len(p.live) != 0 {
		t.Errorf("nothing should stay planted: %v", p.live)
	}
}
