//go:build windows

// agentplant runs the whole plant sequence against a controller, the way the shipped agent will
// (BUILD-PLAN 3.2) and the way the live run needs it: it reads the fakes to plant from a JSON file, reads
// Edge's real OSCrypt key from Local State (DPAPI, in the running user's context -- run it AS the profile's
// user), enrols the batch with the controller, and plants each fake into its Edge store. The driver
// (enrol.Plant) is all-or-nothing: nothing is planted unless the controller accepts, and if any single
// plant fails the whole batch is removed again and the controller told to forget it.
//
// The cookie path is live. The password path is OFF unless -enable-password is passed (and -logins given):
// it stays gated until a test machine has validated that a directly-inserted login is harvested, appears
// without the companion row we skip, and shows nothing to the user. Credential Manager fakes are refused
// (writer not built).
//
// The key never leaves the machine. The laptop joins the controller over TLS with a one-time code, and trusts
// only the controller whose key matches -pin.
package main

import (
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"deceptrix/agent/enrol"
	"deceptrix/agent/fit"
	"deceptrix/agent/winkey"

	_ "modernc.org/sqlite"
)

// fakeSpec is one fake to plant, as read from the -fakes JSON file. store is "cookies" (default) or
// "passwords". service and user are pinned with the controller so it derives the matching token/form and
// the lab serves a recognising decoy site. The seed-derived bits (cookie name; login form origin/realm +
// field names) come from the controller's /enrol reply; the fields here are FALLBACKS used only if the
// controller sends none. For a cookie to be live when harvested, last_used must be recent (expires
// last_used + 14 days) and times_used > 0 (a never-used login has no live session; the planter refuses it).
type fakeSpec struct {
	Store      string `json:"store"` // "cookies" (default) | "passwords"
	Service    string `json:"service"`
	User       string `json:"user"`
	CookieName string `json:"cookie_name,omitempty"` // cookie fallback name
	// password login-form fallbacks (controller's /enrol reply overrides):
	OriginURL   string    `json:"origin_url,omitempty"`
	SignonRealm string    `json:"signon_realm,omitempty"`
	UserField   string    `json:"username_element,omitempty"`
	PassField   string    `json:"password_element,omitempty"`
	Created     time.Time `json:"created"`
	LastUsed    time.Time `json:"last_used"`
	TimesUsed   int       `json:"times_used"`
}

func main() {
	localState := flag.String("localstate", "", "path to Edge Local State (holds the OSCrypt key)")
	cookiesDB := flag.String("cookies", "", "path to the Edge Cookies DB to plant into")
	loginsDB := flag.String("logins", "", "path to the Edge Login Data DB (needed only with -enable-password)")
	enablePassword := flag.Bool("enable-password", false, "allow planting password fakes (OFF by default; only after a test machine has validated the password path)")
	controller := flag.String("controller", "", "controller base URL, e.g. https://controller:8443 (no trailing slash)")
	pin := flag.String("pin", "", "the controller's key, as the operator command prints it")
	code := flag.String("code", "", "one-time code for this laptop, from the operator")
	laptop := flag.String("laptop", "", "this laptop's name, for enrolment")
	user := flag.String("user", "", "the profile user, for enrolment")
	fakesFile := flag.String("fakes", "", "path to a JSON array of fakes to plant")
	flag.Parse()

	if *localState == "" || *cookiesDB == "" || *controller == "" || *pin == "" || *code == "" || *laptop == "" || *user == "" || *fakesFile == "" {
		fmt.Println("ERROR: all of -localstate -cookies -controller -pin -code -laptop -user -fakes are required")
		os.Exit(2)
	}

	raw, err := os.ReadFile(*fakesFile)
	if err != nil {
		fmt.Println("ERROR read fakes:", err)
		os.Exit(1)
	}
	var specs []fakeSpec
	if err := json.Unmarshal(raw, &specs); err != nil {
		fmt.Println("ERROR parse fakes:", err)
		os.Exit(1)
	}
	if len(specs) == 0 {
		fmt.Println("ERROR: no fakes to plant")
		os.Exit(2)
	}

	plantSpecs := make([]enrol.PlantSpec, 0, len(specs))
	havePassword := false
	for _, s := range specs {
		store := s.Store
		if store == "" {
			store = "cookies"
		}
		if store == "passwords" {
			havePassword = true
		}
		plantSpecs = append(plantSpecs, enrol.PlantSpec{
			Store:       store,
			Service:     s.Service,
			User:        s.User,
			CookieName:  s.CookieName,
			OriginURL:   s.OriginURL,
			SignonRealm: s.SignonRealm,
			UserField:   s.UserField,
			PassField:   s.PassField,
			Record:      fit.Record{Service: s.Service, CreatedAt: s.Created, LastUsed: s.LastUsed, TimesUsed: s.TimesUsed},
		})
	}

	if havePassword && !*enablePassword {
		fmt.Println("ERROR: the batch has password fakes but -enable-password is not set " +
			"(the password path stays OFF until a test machine has validated it)")
		os.Exit(2)
	}
	if *enablePassword && *loginsDB == "" {
		fmt.Println("ERROR: -enable-password needs -logins (path to the Edge Login Data DB)")
		os.Exit(2)
	}

	enrolment, secrets, err := enrol.Build(*laptop, *user, plantSpecs)
	if err != nil {
		fmt.Println("ERROR build enrolment:", err)
		os.Exit(1)
	}

	key, err := winkey.EdgeKey(*localState)
	if err != nil {
		fmt.Println("ERROR read Edge key:", err)
		os.Exit(1)
	}

	db, err := sql.Open("sqlite", "file:"+*cookiesDB)
	if err != nil {
		fmt.Println("ERROR open cookies DB:", err)
		os.Exit(1)
	}
	defer db.Close()

	planter := enrol.NewEdgePlanter(db, key)
	if *enablePassword {
		ldb, err := sql.Open("sqlite", "file:"+*loginsDB)
		if err != nil {
			fmt.Println("ERROR open logins DB:", err)
			os.Exit(1)
		}
		defer ldb.Close()
		planter.Passwords = &enrol.PasswordWriter{DB: ldb, Key: key}
		planter.PasswordLive = true // explicit operator opt-in; the batch was already checked above
	}
	client, err := enrol.NewPinnedClient(*controller, *pin)
	if err != nil {
		fmt.Println("ERROR controller:", err)
		os.Exit(2)
	}
	if _, err := client.Join(*code); err != nil {
		fmt.Println("ERROR join:", err)
		os.Exit(1)
	}

	handles, err := enrol.Plant(client, planter, enrolment, secrets)
	if err != nil {
		// Plant has already rolled back any partial plant and told the controller to forget the batch.
		fmt.Println("ERROR plant (batch rolled back):", err)
		os.Exit(1)
	}

	fmt.Printf("PLANTED %d fake(s) via %s\n", len(handles), *controller)
	for _, f := range enrolment.Fakes {
		fmt.Printf("  id=%s store=%s service=%s user=%s rowid=%s\n", f.ID, f.Store, f.Service, f.User, handles[f.ID])
	}
	fmt.Println("undo a cookie with: cookieplant -remove -cookies <path> -rowid <rowid>")
}
