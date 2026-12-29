//go:build windows

// cookieplant plants one fake session cookie into an Edge Cookies DB on Windows, the way the shipped
// agent will (3.2) and the way the live cookie-harvest K3 needs: it reads Edge's real OSCrypt key from
// Local State (DPAPI-unprotected in the running user's context), AES-GCM-encrypts the token into a v10
// blob the same OSCrypt path the password store uses, and inserts the row into the v24 `cookies` table.
// The key never leaves the machine. Run it AS the profile's user (so DPAPI resolves).
package main

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
	"unsafe"

	"deceptrix/agent/store"
	_ "modernc.org/sqlite"
	"golang.org/x/sys/windows"
)

var crypt32 = windows.NewLazySystemDLL("crypt32.dll")
var procUnprotect = crypt32.NewProc("CryptUnprotectData")

// dpapiUnprotect calls CryptUnprotectData in the current user's context.
func dpapiUnprotect(in []byte) ([]byte, error) {
	var out windows.DataBlob
	inBlob := windows.DataBlob{Size: uint32(len(in)), Data: &in[0]}
	r, _, err := procUnprotect.Call(uintptr(unsafe.Pointer(&inBlob)), 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, fmt.Errorf("CryptUnprotectData failed: %v", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

// edgeKey reads os_crypt.encrypted_key from Local State, strips the 5-byte "DPAPI" prefix and unprotects it.
func edgeKey(localState string) ([]byte, error) {
	raw, err := os.ReadFile(localState)
	if err != nil {
		return nil, err
	}
	var ls struct {
		OSCrypt struct {
			EncryptedKey string `json:"encrypted_key"`
		} `json:"os_crypt"`
	}
	if err := json.Unmarshal(raw, &ls); err != nil {
		return nil, err
	}
	blob, err := base64.StdEncoding.DecodeString(ls.OSCrypt.EncryptedKey)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(string(blob), "DPAPI") {
		return nil, fmt.Errorf("encrypted_key is not DPAPI-wrapped")
	}
	return dpapiUnprotect(blob[5:])
}

func main() {
	localState := flag.String("localstate", "", "path to Edge Local State")
	cookiesDB := flag.String("cookies", "", "path to Edge Cookies DB")
	host := flag.String("host", "", "cookie host_key")
	name := flag.String("name", "", "cookie name")
	token := flag.String("token", "", "the fake session token (plaintext) to encrypt and plant")
	remove := flag.Bool("remove", false, "delete the row (host_key,name) instead of planting it (undoes a plant)")
	flag.Parse()

	if *remove {
		if *cookiesDB == "" || *host == "" || *name == "" {
			fmt.Println("ERROR: -remove needs -cookies -host -name")
			os.Exit(2)
		}
		db, err := sql.Open("sqlite", "file:"+*cookiesDB)
		if err != nil {
			fmt.Println("ERROR open:", err)
			os.Exit(1)
		}
		defer db.Close()
		res, err := db.Exec(`delete from cookies where host_key=? and name=?`, *host, *name)
		if err != nil {
			fmt.Println("ERROR delete:", err)
			os.Exit(1)
		}
		n, _ := res.RowsAffected()
		fmt.Printf("REMOVED host=%s name=%s rows=%d\n", *host, *name, n)
		return
	}

	if *localState == "" || *cookiesDB == "" || *host == "" || *name == "" || *token == "" {
		fmt.Println("ERROR: all of -localstate -cookies -host -name -token are required")
		os.Exit(2)
	}

	key, err := edgeKey(*localState)
	if err != nil {
		fmt.Println("ERROR key:", err)
		os.Exit(1)
	}
	enc, err := store.V10(key, *token)
	if err != nil {
		fmt.Println("ERROR encrypt:", err)
		os.Exit(1)
	}

	db, err := sql.Open("sqlite", "file:"+*cookiesDB)
	if err != nil {
		fmt.Println("ERROR open:", err)
		os.Exit(1)
	}
	defer db.Close()
	created := store.ToChrome(time.Now())
	expires := created + int64(14*24*time.Hour/time.Microsecond)
	// OR REPLACE so re-planting the same cookie refreshes it rather than hitting the unique index
	// (host_key, top_frame_site_key, has_cross_site_ancestor, name, path, source_scheme, source_port).
	_, err = db.Exec(`insert or replace into cookies
		(creation_utc, host_key, top_frame_site_key, name, value, encrypted_value, path, expires_utc,
		 is_secure, is_httponly, last_access_utc, has_expires, is_persistent, priority, samesite,
		 source_scheme, source_port, last_update_utc, source_type, has_cross_site_ancestor)
		values (?,?,'',?, '', ?, '/', ?, 1,1,?,1,1,1,1,2,443,?,1,0)`,
		created, *host, *name, enc, expires, created, created)
	if err != nil {
		fmt.Println("ERROR insert:", err)
		os.Exit(1)
	}
	fmt.Printf("PLANTED host=%s name=%s key_len=%d blob_len=%d\n", *host, *name, len(key), len(enc))
}
