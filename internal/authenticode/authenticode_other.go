//go:build !windows

package authenticode

import "errors"

// ErrUnsigned means the file has no valid signature.
var ErrUnsigned = errors.New("no valid signature")

// Signer is Windows-only.
func Signer(string) (string, error) { return "", errors.New("Authenticode is Windows-only") }
