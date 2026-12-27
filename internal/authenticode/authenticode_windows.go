// Package authenticode reads who signed a program file, offline.
//
// It asks Windows (WinVerifyTrust) whether the file's embedded Authenticode
// signature is valid and returns the signing certificate's display name,
// e.g. "Mozilla Corporation". Revocation checks are switched off and URL
// retrieval is limited to the local cache, so the check never goes online –
// a tool that watches who phones home must not phone home itself.
// Used only by cluckify-svc (trusted updates of locked programs).
package authenticode

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wintrust                           = windows.NewLazySystemDLL("wintrust.dll")
	procWTHelperProvDataFromStateData  = wintrust.NewProc("WTHelperProvDataFromStateData")
	procWTHelperGetProvSignerFromChain = wintrust.NewProc("WTHelperGetProvSignerFromChain")
)

// certNameSimpleDisplay is CERT_NAME_SIMPLE_DISPLAY_TYPE; certNameIssuer
// is CERT_NAME_ISSUER_FLAG.
const (
	certNameSimpleDisplay = 4
	certNameIssuer        = 1
)

// Info is who signed a file: the signing certificate's subject and the
// certificate authority that issued it. Both come from a signature that
// WinVerifyTrust has verified – never from the file's metadata.
type Info struct {
	Subject string
	Issuer  string
}

// ErrUnsigned means the file has no valid signature.
var ErrUnsigned = errors.New("no valid signature")

// Signer returns the subject of the certificate that validly signed the
// file at path, or ErrUnsigned (wrapped with the Windows reason).
func Signer(path string) (string, error) {
	i, err := Verify(path)
	return i.Subject, err
}

// Verify checks the file's Authenticode signature offline and returns who
// signed it. An error means it is not validly signed.
func Verify(path string) (Info, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Info{}, err
	}
	file := windows.WinTrustFileInfo{FilePath: p}
	file.Size = uint32(unsafe.Sizeof(file))
	data := windows.WinTrustData{
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&file),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_REVOCATION_CHECK_NONE | windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_DISABLE_MD2_MD4,
	}
	data.Size = uint32(unsafe.Sizeof(data))
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	defer func() {
		data.StateAction = windows.WTD_STATEACTION_CLOSE
		windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	}()
	if verr != nil {
		return Info{}, fmt.Errorf("%w: %v", ErrUnsigned, verr)
	}
	prov, _, _ := procWTHelperProvDataFromStateData.Call(uintptr(data.StateData))
	if prov == 0 {
		return Info{}, errors.New("signature verified, but the signer could not be read")
	}
	sgnr, _, _ := procWTHelperGetProvSignerFromChain.Call(prov, 0, 0, 0)
	if sgnr == 0 {
		return Info{}, errors.New("signature verified, but the signer could not be read")
	}
	// CRYPT_PROVIDER_SGNR: cbStruct DWORD, sftVerifyAsOf FILETIME,
	// csCertChain DWORD, pasCertChain *CRYPT_PROVIDER_CERT (offset 16 on
	// 64-bit). CRYPT_PROVIDER_CERT: cbStruct DWORD, pCert PCCERT_CONTEXT
	// (offset 8).
	type providerSgnr struct {
		size      uint32
		verifyAt  windows.Filetime
		chainLen  uint32
		certChain uintptr
	}
	type providerCert struct {
		size uint32
		cert *windows.CertContext
	}
	sg := (*providerSgnr)(unsafe.Pointer(sgnr))
	if sg.chainLen == 0 || sg.certChain == 0 {
		return Info{}, errors.New("signature verified, but it has no certificate chain")
	}
	pc := (*providerCert)(unsafe.Pointer(sg.certChain))
	if pc.cert == nil {
		return Info{}, errors.New("signature verified, but it has no signing certificate")
	}
	name := func(flags uint32) string {
		buf := make([]uint16, 512)
		n := windows.CertGetNameString(pc.cert, certNameSimpleDisplay, flags, nil, &buf[0], uint32(len(buf)))
		if n <= 1 {
			return ""
		}
		return windows.UTF16ToString(buf[:n])
	}
	i := Info{Subject: name(0), Issuer: name(certNameIssuer)}
	if i.Subject == "" {
		return Info{}, errors.New("signature verified, but the signer has no name")
	}
	return i, nil
}
