package enrol

import "fmt"

// EnrolAPI is the controller side the driver talks to. *Client is the real one; tests pass a stub.
type EnrolAPI interface {
	Enrol(e Enrolment) (Accepted, error)
	Planted(laptop, user string, handles map[string]string) error
	Forget(ids []string) error
}

// Planter writes one fake into its store on the machine and hands back the store's own handle for it (the
// cookie or password row number as text, the credential's target name). Removing takes that handle back.
// The real planter is machine- and Windows-specific and is wired when a test machine is available; the
// driver's job is only to call these in the right order and clean up if one fails.
type Planter interface {
	PlantCookie(f Fake, token string) (handle string, err error)
	PlantPassword(f Fake, password string) (handle string, err error)
	PlantCredential(f Fake, password string) (handle string, err error)
	Remove(f Fake, handle string) error
}

// Plant runs the whole sequence for one batch of fakes: ask the controller to accept them, plant each one,
// then tell the controller the handles so a later check can tell our fakes apart from the person's own.
// Nothing is planted unless the controller accepts first. If any single plant fails, every fake already
// planted in this batch is removed again and the controller is told to forget the batch, so we never leave
// a half-planted mess or a fake the controller does not know about.
func Plant(api EnrolAPI, p Planter, e Enrolment, secrets map[string]string) (map[string]string, error) {
	accepted, err := api.Enrol(e)
	if err != nil {
		_ = api.Forget(idsOf(e.Fakes)) // it may have accepted and only the answer was lost
		return nil, fmt.Errorf("ask controller to accept: %w", err)
	}
	if !accepted.Accepted {
		return nil, fmt.Errorf("controller declined the batch: %s", accepted.Reason)
	}

	handles := make(map[string]string, len(e.Fakes))
	var planted []Fake // in order, so we can undo back to front
	undo := func() {
		for i := len(planted) - 1; i >= 0; i-- {
			f := planted[i]
			_ = p.Remove(f, handles[f.ID])
		}
		_ = api.Forget(idsOf(e.Fakes))
	}

	for _, f := range e.Fakes {
		var handle string
		switch f.Store {
		case cookieStore:
			name, token := accepted.cookieGrant(f.ID)
			if token == "" {
				err = fmt.Errorf("controller returned no token for the cookie fake")
				break
			}
			if name == "" {
				name = f.CookieName // fallback to the spec's name while the controller rolls out nested cookies{}
			}
			if name == "" {
				err = fmt.Errorf("no cookie name: the controller supplied none and the spec carries none")
				break
			}
			f.CookieName = name // plant under the controller's seed-derived name, never a guess
			handle, err = p.PlantCookie(f, token)
		case passwordStore:
			if secrets[f.ID] == "" {
				err = fmt.Errorf("no password held for this fake")
				break
			}
			if form, ok := accepted.Logins[f.ID]; ok {
				// plant under the controller's assembled form, never a local guess; the spec's own form
				// fields stay as the fallback while the controller rolls this out.
				f.OriginURL = form.OriginURL
				f.SignonRealm = form.SignonRealm
				f.UserField = form.UsernameField
				f.PassField = form.PasswordField
			}
			handle, err = p.PlantPassword(f, secrets[f.ID])
		case credManStore:
			if secrets[f.ID] == "" {
				err = fmt.Errorf("no password held for this fake")
				break
			}
			handle, err = p.PlantCredential(f, secrets[f.ID])
		default:
			err = fmt.Errorf("unknown store %q", f.Store)
		}
		if err != nil {
			undo()
			return nil, fmt.Errorf("plant into %s store: %w", f.Store, err)
		}
		handles[f.ID] = handle
		planted = append(planted, f)
	}

	if err := api.Planted(e.Laptop, e.User, handles); err != nil {
		undo()
		return nil, fmt.Errorf("tell controller what was planted: %w", err)
	}
	return handles, nil
}

func idsOf(fakes []Fake) []string {
	ids := make([]string, len(fakes))
	for i, f := range fakes {
		ids[i] = f.ID
	}
	return ids
}
