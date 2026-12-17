package rules

import (
	"testing"
	"time"
)

func TestMatchHost(t *testing.T) {
	cases := []struct {
		p, h string
		want bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "www.example.com", true},
		{"example.com", "badexample.com", false},
		{"*.example.com", "a.b.example.com", true},
		{"EXAMPLE.com.", "Example.COM", true},
		{"10.0.0.0/8", "10.2.3.4", true},
		{"10.0.0.0/8", "11.2.3.4", false},
		{"10.0.0.0/8", "example.com", false},
		{"1.2.3.4", "1.2.3.4", true},
		{"::1", "[::1]", true},
		{"2001:db8::/32", "2001:db8::5", true},
		{"*", "anything", true},
		{"", "anything", true},
	}
	for _, c := range cases {
		if got := matchHost(c.p, c.h); got != c.want {
			t.Errorf("matchHost(%q,%q)=%v want %v", c.p, c.h, got, c.want)
		}
	}
}

func TestEngineOrderAndDefault(t *testing.T) {
	e := NewEngine(Block, []Rule{
		{ID: "a", Enabled: true, Action: Block, Host: "ads.example.com"},
		{ID: "b", Enabled: true, Action: Allow, Host: "example.com", Ports: "443"},
		{ID: "c", Enabled: true, Action: Allow, App: "firefox.exe"},
	})
	if d := e.Evaluate(Request{Host: "ads.example.com", Port: 443}); d.Action != Block || d.RuleID != "a" {
		t.Fatalf("expected block by a, got %+v", d)
	}
	if d := e.Evaluate(Request{Host: "www.example.com", Port: 443}); d.Action != Allow || d.RuleID != "b" {
		t.Fatalf("expected allow by b, got %+v", d)
	}
	if d := e.Evaluate(Request{Host: "www.example.com", Port: 80}); d.Action != Block || d.RuleID != "" {
		t.Fatalf("expected default deny, got %+v", d)
	}
	if d := e.Evaluate(Request{Host: "x.org", Port: 80, App: `C:\Program Files\Mozilla\FIREFOX.EXE`}); d.Action != Allow {
		t.Fatalf("expected app allow, got %+v", d)
	}
	if e.Hits("a") != 1 {
		t.Fatalf("hits not counted")
	}
}

func TestExpiryAndDisabled(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	e := NewEngine(Allow, []Rule{
		{ID: "x", Enabled: true, Action: Block, Host: "a.com", Expires: &past},
		{ID: "y", Enabled: false, Action: Block, Host: "a.com"},
	})
	if d := e.Evaluate(Request{Host: "a.com", Port: 1}); d.Action != Allow {
		t.Fatalf("expired/disabled rules must not match: %+v", d)
	}
}

func TestPorts(t *testing.T) {
	if _, err := parsePorts("80, 443,1000-2000"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"0", "70000", "5-1", "abc"} {
		if _, err := parsePorts(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
	r := Rule{Enabled: true, Action: Block, Ports: "1000-2000"}
	if !r.matches(Request{Host: "h", Port: 1500}, time.Now()) || r.matches(Request{Host: "h", Port: 2001}, time.Now()) {
		t.Fatal("port range")
	}
}

type fakeList map[string]bool

func (f fakeList) Match(h string) bool { return f[h] }

func TestRulesThenListsThenDefault(t *testing.T) {
	e := NewEngine(Allow, []Rule{{ID: "ok", Enabled: true, Action: Allow, Host: "fp.test"}})
	e.SetLists([]List{{ID: "hz", Name: "HaGeZi", M: fakeList{"ads.test": true, "fp.test": true}}})
	if d := e.Evaluate(Request{Host: "ads.test", Port: 443}); d.Action != Block || d.RuleID != "list:hz" {
		t.Fatalf("list should block: %+v", d)
	}
	if d := e.Evaluate(Request{Host: "fp.test", Port: 443}); d.Action != Allow || d.RuleID != "ok" {
		t.Fatalf("explicit allow rule must override list: %+v", d)
	}
	if d := e.Evaluate(Request{Host: "other.test", Port: 443}); d.Action != Allow || d.RuleID != "" {
		t.Fatalf("default: %+v", d)
	}
	if e.Hits("list:hz") != 1 {
		t.Fatal("list hits not counted")
	}
}
