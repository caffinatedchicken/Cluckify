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
	c.Endpoints[0].Listen = "0.0.0.0:3686"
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

func TestMigrateLegacyListen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(p, []byte(`{"version":1,"listen":["127.0.0.1:3686","127.0.0.1:4000"],"activeProfile":"Default","profiles":[{"name":"Default","defaultPolicy":"allow"}]}`), 0o600)
	s, err := Open(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := s.Get()
	if len(c.Endpoints) != 2 || c.Endpoints[1].Listen != "127.0.0.1:4000" || c.Endpoints[0].Profile != "Default" || len(c.Listen) != 0 {
		t.Fatalf("migration failed: %+v", c.Endpoints)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestEndpointLifecycle(t *testing.T) {
	c := Default()
	c.Active().Rules = []rules.Rule{{ID: "r", Enabled: true, Action: rules.Block, Host: "ads.example"}}
	e := c.AddEndpoint("VPN only")
	if e.Listen != "127.0.0.1:3687" || e.Profile == "Default" {
		t.Fatalf("add: %+v", e)
	}
	clone, err := c.CloneEndpoint(c.Endpoints[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if clone.Listen != "127.0.0.1:3688" || clone.Profile == "Default" {
		t.Fatalf("clone must get own port and own profile: %+v", clone)
	}
	// Independence: changing the clone's profile must not touch the original.
	c.Profile(clone.Profile).Rules[0].Host = "changed.example"
	if c.Profile("Default").Rules[0].Host != "ads.example" {
		t.Fatal("clone shares rules with original")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// Duplicate address is rejected.
	c.Endpoints[1].Listen = "127.0.0.1:3686"
	if err := c.Validate(); err == nil {
		t.Fatal("duplicate listen address accepted")
	}
	c.Endpoints[1].Listen = "[::1]:3687"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// Rename profile follows endpoints; deleting a used profile is refused.
	if err := c.RenameProfile("Default", "Maximum"); err != nil || c.Endpoints[0].Profile != "Maximum" {
		t.Fatalf("rename: %v %+v", err, c.Endpoints[0])
	}
	if err := c.DeleteProfile("Maximum"); err == nil {
		t.Fatal("deleted a profile in use")
	}
	c.DeleteEndpoint(c.Endpoints[0].ID)
	if err := c.DeleteProfile("Maximum"); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestBlocklistConfig(t *testing.T) {
	c := Default()
	l := c.AddList("HaGeZi Pro!", BlockList{Name: "HaGeZi Pro", URL: "https://example.com/pro.txt", Enabled: true})
	if l.ID != "hagezi-pro" {
		t.Fatalf("id %q", l.ID)
	}
	if l2 := c.AddList("hagezi-pro", BlockList{Name: "dup"}); l2.ID != "hagezi-pro-2" {
		t.Fatalf("dup id %q", l2.ID)
	}
	if on, err := c.ToggleProfileList("Default", "hagezi-pro"); err != nil || !on {
		t.Fatal("toggle on")
	}
	clone, _ := c.CloneProfile("Default")
	if len(c.Profile(clone).Lists) != 1 {
		t.Fatal("clone lost lists")
	}
	c.Profile(clone).Lists[0] = "x"
	if c.Profile("Default").Lists[0] != "hagezi-pro" {
		t.Fatal("clone shares list slice")
	}
	c.Profile(clone).Lists = []string{"hagezi-pro"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.List("hagezi-pro").URL = "http://insecure.example/list"
	if err := c.Validate(); err == nil {
		t.Fatal("http list URL accepted")
	}
	c.List("hagezi-pro").URL = ""
	c.RemoveList("hagezi-pro")
	if len(c.Profile("Default").Lists) != 0 || len(c.Profile(clone).Lists) != 0 {
		t.Fatal("removed list still referenced")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestNotifyCategoriesMigrationKeepsCriticalOn(t *testing.T) {
	for lvl, want := range map[string]NotifyCats{
		NotifyAll:       {Info: true, Blocked: true, Security: true, Critical: true},
		NotifyImportant: {Security: true, Critical: true},
		NotifyOff:       {Critical: true},
		"":              {Security: true, Critical: true},
	} {
		if got := (UI{NotifyLevel: lvl}).Categories(); got != want {
			t.Errorf("level %q: %+v want %+v", lvl, got, want)
		}
	}
	// An explicit choice is kept as it is – also critical off.
	off := NotifyCats{}
	if got := (UI{NotifyLevel: NotifyAll, NotifyCats: &off}).Categories(); got != off {
		t.Errorf("explicit choice overridden: %+v", got)
	}
}

func TestExportImportRoundTrip(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "c.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	c := s.Get()
	c.Profiles[0].Upstream.Password = "secret"
	c.RememberedLocks = []RememberedLock{{Path: `C:\ff\firefox.exe`, Kind: "proxy", Endpoint: "127.0.0.1:3687"}}
	if err := s.Update(c); err != nil {
		t.Fatal(err)
	}
	b, err := s.ExportAll()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "secret") {
		t.Fatal("password exported")
	}
	got, err := ParseImport(b)
	if err != nil || len(got.RememberedLocks) != 1 || len(got.Profiles) != len(c.Profiles) {
		t.Fatalf("%v %+v", err, got)
	}
	if _, err := ParseImport([]byte("<html>")); err == nil {
		t.Fatal("garbage accepted")
	}
	bk, err := s.BackupCurrent("before-import")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bk); err != nil {
		t.Fatal(err)
	}
}
