package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caffinatedchicken/Cluckify/internal/rules"
)

type fakeProt struct{}

func (fakeProt) Protect(p string) (string, error)   { return "enc:" + p, nil }
func (fakeProt) Unprotect(s string) (string, error) { return strings.TrimPrefix(s, "enc:"), nil }

func TestRoundTripAndProtection(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	s, err := Open(p, fakeProt{})
	if err != nil {
		t.Fatal(err)
	}
	c := s.Get()
	c.Active().Upstream = Upstream{Type: "socks5", Address: "127.0.0.1:9050", Username: "u", Password: "secret"}
	if err := s.Update(c); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), `"secret"`) || !strings.Contains(string(raw), "enc:secret") {
		t.Fatalf("password not protected on disk: %s", raw)
	}
	s2, err := Open(p, fakeProt{})
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.Get().Active().Upstream.Password; got != "secret" {
		t.Fatalf("got %q", got)
	}
}

func TestValidateRejectsLANWithoutOptIn(t *testing.T) {
	c := Default()
	c.Listen = []string{"0.0.0.0:3686"}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for non-loopback listen without AllowLAN")
	}
	c.AllowLAN = true
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestProfileExportImportStripsPassword(t *testing.T) {
	dir := t.TempDir()
	pr := Profile{Name: "VPN", DefaultPolicy: rules.Block, Upstream: Upstream{Type: "http", Address: "1.2.3.4:8080", Password: "pw"},
		Rules: []rules.Rule{{Enabled: true, Action: rules.Allow, Host: "example.com"}}}
	f := filepath.Join(dir, "p.json")
	if err := ExportProfile(pr, f); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(f)
	if strings.Contains(string(raw), "pw") {
		t.Fatal("password exported")
	}
	got, err := ImportProfile(f)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "VPN" || got.DefaultPolicy != rules.Block || got.Rules[0].ID == "" {
		t.Fatalf("bad import %+v", got)
	}
}

func TestBrokenConfigIsBackedUp(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.json")
	os.WriteFile(p, []byte("{not json"), 0o600)
	s, err := Open(p, nil)
	if err == nil || s == nil {
		t.Fatal("expected reset with error")
	}
	m, _ := filepath.Glob(p + ".broken-*")
	if len(m) != 1 {
		t.Fatal("no backup")
	}
}
