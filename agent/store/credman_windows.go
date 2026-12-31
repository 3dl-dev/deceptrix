//go:build windows

package store

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32           = windows.NewLazySystemDLL("advapi32.dll")
	procCredEnumerateW = advapi32.NewProc("CredEnumerateW")
	procCredFree       = advapi32.NewProc("CredFree")
)

// credentialW mirrors the Win32 CREDENTIALW struct. Only TargetName is read; the credential blob is
// never touched, so no secret is read.
type credentialW struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// WindowsCredLister reads the target names in Credential Manager via CredEnumerateW. It copies out only
// the target names (never a credential blob), frees the OS buffer, and returns the names for transient
// matching. An empty store (ERROR_NOT_FOUND) is no credentials, not an error.
func WindowsCredLister() ([]string, error) {
	var count uint32
	var creds **credentialW
	r, _, err := procCredEnumerateW.Call(0, 0,
		uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&creds)))
	if r == 0 {
		if err == windows.ERROR_NOT_FOUND {
			return nil, nil
		}
		return nil, err
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(creds)))

	arr := unsafe.Slice(creds, int(count))
	out := make([]string, 0, count)
	for _, c := range arr {
		out = append(out, windows.UTF16PtrToString(c.TargetName))
	}
	return out, nil
}
