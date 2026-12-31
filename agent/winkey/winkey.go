//go:build windows

// Package winkey reads Microsoft Edge's OSCrypt key from Local State on Windows, in the running user's own
// DPAPI context. The key never leaves the machine. It is shared by the agent's Windows plant commands so
// the key-reading path has exactly one implementation.
package winkey

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	crypt32       = windows.NewLazySystemDLL("crypt32.dll")
	procUnprotect = crypt32.NewProc("CryptUnprotectData")
)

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

// EdgeKey reads os_crypt.encrypted_key from Local State, strips the 5-byte "DPAPI" prefix and unprotects it
// to the raw AES key the v10/v24 stores are encrypted under. Call it AS the profile's user so DPAPI resolves.
func EdgeKey(localState string) ([]byte, error) {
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
