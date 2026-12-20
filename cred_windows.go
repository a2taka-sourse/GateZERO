//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// winCredential mirrors the Win32 CREDENTIALW structure (amd64 layout).
type winCredential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

var (
	advapi32  = syscall.NewLazyDLL("advapi32.dll")
	credReadW = advapi32.NewProc("CredReadW")
	credFree  = advapi32.NewProc("CredFree")
)

// readCredential reads a generic credential from the Windows Credential
// Manager. It returns "" when the entry does not exist or cannot be read.
func readCredential(target string) string {
	name, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return ""
	}
	var p *winCredential
	ok, _, _ := credReadW.Call(uintptr(unsafe.Pointer(name)), 1 /* CRED_TYPE_GENERIC */, 0, uintptr(unsafe.Pointer(&p)))
	if ok == 0 || p == nil {
		return ""
	}
	defer credFree.Call(uintptr(unsafe.Pointer(p)))
	if p.CredentialBlob == nil || p.CredentialBlobSize == 0 {
		return ""
	}
	blob := unsafe.Slice(p.CredentialBlob, p.CredentialBlobSize)
	utf16 := len(blob) >= 2
	for i := 1; i < len(blob); i += 2 {
		if blob[i] != 0 {
			utf16 = false
			break
		}
	}
	if !utf16 {
		return string(blob)
	}
	u := make([]uint16, len(blob)/2)
	for i := range u {
		u[i] = uint16(blob[2*i]) | uint16(blob[2*i+1])<<8
	}
	return syscall.UTF16ToString(u)
}
