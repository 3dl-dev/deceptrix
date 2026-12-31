//go:build windows

// cookieplant plants one fake session cookie into an Edge Cookies DB on Windows, the way the shipped
// agent will (3.2) and the way the live cookie-harvest K3 needs: it reads Edge's real OSCrypt key from
// Local State (DPAPI-unprotected in the running user's context), AES-GCM-encrypts the token into a v10
// blob the same OSCrypt path the password store uses, and inserts the row into the v24 `cookies` table.
// The key never leaves the machine. Run it AS the profile's user (so DPAPI resolves).
package main

import (
	"database/sql"
	"flag"
	"fmt"
	"os"
	"time"

	"deceptrix/agent/store"
	"deceptrix/agent/winkey"
	_ "modernc.org/sqlite"
)

func main() {
	localState := flag.String("localstate", "", "path to Edge Local State")
	cookiesDB := flag.String("cookies", "", "path to Edge Cookies DB")
	host := flag.String("host", "", "cookie host_key")
	name := flag.String("name", "", "cookie name")
	token := flag.String("token", "", "the fake session token (plaintext) to encrypt and plant")
	remove := flag.Bool("remove", false, "delete the planted row by its -rowid (undoes a plant)")
	rowid := flag.Int64("rowid", 0, "native handle (rowid) a plant returned, for -remove")
	flag.Parse()

	if *remove {
		if *cookiesDB == "" || *rowid == 0 {
			fmt.Println("ERROR: -remove needs -cookies -rowid (the rowid a plant printed)")
			os.Exit(2)
		}
		db, err := sql.Open("sqlite", "file:"+*cookiesDB)
		if err != nil {
			fmt.Println("ERROR open:", err)
			os.Exit(1)
		}
		defer db.Close()
		n, err := store.RemoveCookie(db, *rowid)
		if err != nil {
			fmt.Println("ERROR delete:", err)
			os.Exit(1)
		}
		fmt.Printf("REMOVED rowid=%d rows=%d\n", *rowid, n)
		return
	}

	if *localState == "" || *cookiesDB == "" || *host == "" || *name == "" || *token == "" {
		fmt.Println("ERROR: all of -localstate -cookies -host -name -token are required")
		os.Exit(2)
	}

	key, err := winkey.EdgeKey(*localState)
	if err != nil {
		fmt.Println("ERROR key:", err)
		os.Exit(1)
	}

	db, err := sql.Open("sqlite", "file:"+*cookiesDB)
	if err != nil {
		fmt.Println("ERROR open:", err)
		os.Exit(1)
	}
	defer db.Close()
	// The shared, Linux-tested plant path (store.PlantCookie): v10-encrypt under the DPAPI key and
	// upsert in place so a re-plant refreshes the row and keeps its native handle.
	id, err := store.PlantCookie(db, key, store.CookiePlant{Host: *host, Name: *name, Token: *token, Created: time.Now()})
	if err != nil {
		fmt.Println("ERROR plant:", err)
		os.Exit(1)
	}
	fmt.Printf("PLANTED host=%s name=%s key_len=%d rowid=%d\n", *host, *name, len(key), id)
}
