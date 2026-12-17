package proxy

import (
	"io"
	"net"
	"strings"
	"testing"

	"github.com/caffinatedchicken/Cluckify/internal/ban"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
)

type listM struct{ host string }

func (l listM) Match(h string) bool { return strings.HasSuffix(h, l.host) }

func TestHardDenyBeatsAllowRulesAndAllowlistMode(t *testing.T) {
	s, addr := startProxy(t, rules.Block, []rules.Rule{{ID: "allow", Enabled: true, Action: rules.Allow, Host: "127.0.0.1"}})
	_, _, port := origin(t)
	if body, rep, err := socksGet(addr, "127.0.0.1", port, "/a"); err != nil || rep != 0 || body != "hello /a" {
		t.Fatalf("setup: %q %d %v", body, rep, err)
	}
	s.SetHardDeny(rules.NewEngine(rules.Allow, []rules.Rule{{ID: "h", Enabled: true, Action: rules.Block, Host: "127.0.0.0/8"}}))
	if _, rep, err := socksGet(addr, "127.0.0.1", port, "/b"); err != nil || rep == 0 {
		t.Fatalf("HARD DENY not enforced: rep=%d err=%v", rep, err)
	}
	waitFor(t, func() bool { return strings.Contains(lastReason(s), ReasonHardDeny+": ") })
}

func TestQuarantineAfterGuardViolations(t *testing.T) {
	s, addr := startProxy(t, rules.Allow, nil)
	_, _, port := origin(t)
	m := ban.New()
	m.Configure(ban.Settings{Enabled: true, Threshold: 3})
	s.SetQuarantine(m)
	s.SetSettings(Settings{Guard: guardFor(t, "80,443", false)})
	for i := 0; i < 3; i++ {
		socksGet(addr, "127.0.0.1", port, "/")
	}
	if q, why := m.Check("test.exe"); !q || !strings.Contains(why, "forbidden port") {
		t.Fatalf("not quarantined: %v %q", q, why)
	}
	// Now even an allowed destination is refused for this app.
	s.SetSettings(Settings{})
	if _, rep, err := socksGet(addr, "127.0.0.1", port, "/"); err != nil || rep == 0 {
		t.Fatalf("quarantined app got through: rep=%d err=%v", rep, err)
	}
	waitFor(t, func() bool { return strings.Contains(lastReason(s), "CLUCKBAN") })
	m.Release("test.exe")
	if body, rep, err := socksGet(addr, "127.0.0.1", port, "/ok"); err != nil || rep != 0 || body != "hello /ok" {
		t.Fatalf("after release: %q %d %v", body, rep, err)
	}
}

func TestBlocklistAndRuleHitsNeverQuarantine(t *testing.T) {
	eng := rules.NewEngine(rules.Allow, []rules.Rule{{ID: "b", Enabled: true, Action: rules.Block, Host: "tracker.example"}})
	eng.SetLists([]rules.List{{ID: "l", Name: "ads", M: listM{"ads.example"}}})
	s, addr := startProxy(t, rules.Allow, nil)
	s.SetRules(eng)
	m := ban.New()
	m.Configure(ban.Settings{Enabled: true, Threshold: 2})
	s.SetQuarantine(m)
	for i := 0; i < 5; i++ {
		socksGet(addr, "x.ads.example", 443, "/")
		socksGet(addr, "tracker.example", 443, "/")
	}
	if q, _ := m.Check("test.exe"); q {
		t.Fatal("ordinary block hits caused a quarantine")
	}
}

func TestInvalidRequestsCount(t *testing.T) {
	s, addr := startProxy(t, rules.Allow, nil)
	m := ban.New()
	m.Configure(ban.Settings{Enabled: true, Threshold: 2})
	s.SetQuarantine(m)
	for i := 0; i < 2; i++ {
		// A browser opening the proxy port as a website.
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		io.Copy(io.Discard, c)
		c.Close()
	}
	if q, why := m.Check("test.exe"); !q || !strings.Contains(why, "invalid proxy request") {
		t.Fatalf("%v %q", q, why)
	}
}
