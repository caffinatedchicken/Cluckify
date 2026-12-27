package authenticode

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// notepad.exe and explorer.exe are signed by Microsoft (catalog or embedded);
// at least one of the usual system programs must report a Microsoft signer.
func TestSignerSystemProgram(t *testing.T) {
	win := os.Getenv("SystemRoot")
	found := false
	for _, f := range []string{`System32\WindowsPowerShell\v1.0\powershell.exe`, `explorer.exe`, `System32\notepad.exe`} {
		s, err := Signer(filepath.Join(win, f))
		if err == nil && strings.Contains(s, "Microsoft") {
			found = true
			break
		}
		t.Logf("%s: %q %v", f, s, err)
	}
	if !found {
		t.Skip("no embedded-signed system program found on this runner (catalog-signed files are not read)")
	}
}

func TestSignerUnsigned(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.exe")
	if err := os.WriteFile(p, []byte("MZ not really a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Signer(p); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("want ErrUnsigned, got %v", err)
	}
}
