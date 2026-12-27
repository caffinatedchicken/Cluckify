//go:build !windows

package authenticode

import "errors"

// ErrUnsigned means the file has no valid signature.
var ErrUnsigned = errors.New("no valid signature")

// Info is who signed a file.
type Info struct{ Subject, Issuer string }

// Verify is Windows-only.
func Verify(string) (Info, error) { return Info{}, errors.New("Authenticode is Windows-only") }

// Signer is Windows-only.
func Signer(string) (string, error) { return "", errors.New("Authenticode is Windows-only") }
