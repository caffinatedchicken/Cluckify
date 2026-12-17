//go:build windows

package winapi

import (
	"encoding/base64"
	"errors"
	"strings"
	"syscall"
	"unsafe"
)

var (
	crypt32                = syscall.NewLazyDLL("crypt32.dll")
	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")
	procLocalFree          = kernel32.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

const cryptProtectUIForbidden = 0x1

// DPAPI protects secrets with the current Windows user's credentials, so the
// config file is useless if copied to another account or machine.
type DPAPI struct{}

const dpapiPrefix = "dpapi:"

// Protect encrypts plain for the current user.
func (DPAPI) Protect(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	in := []byte(plain)
	inB := dataBlob{cbData: uint32(len(in)), pbData: &in[0]}
	var out dataBlob
	r, _, err := procCryptProtectData.Call(uintptr(unsafe.Pointer(&inB)), 0, 0, 0, 0, cryptProtectUIForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return "", err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	enc := unsafe.Slice(out.pbData, out.cbData)
	return dpapiPrefix + base64.StdEncoding.EncodeToString(enc), nil
}

// Unprotect decrypts a value produced by Protect.
func (DPAPI) Unprotect(stored string) (string, error) {
	if !strings.HasPrefix(stored, dpapiPrefix) {
		return "", errors.New("value is not DPAPI protected")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, dpapiPrefix))
	if err != nil || len(raw) == 0 {
		return "", errors.New("invalid protected value")
	}
	inB := dataBlob{cbData: uint32(len(raw)), pbData: &raw[0]}
	var out dataBlob
	r, _, err := procCryptUnprotectData.Call(uintptr(unsafe.Pointer(&inB)), 0, 0, 0, 0, cryptProtectUIForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return "", err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return string(unsafe.Slice(out.pbData, out.cbData)), nil
}
