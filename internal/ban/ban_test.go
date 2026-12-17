package ban

import (
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func newTest(s Settings) (*Manager, *clock) {
	c := &clock{time.Date(2026, 12, 17, 17, 0, 0, 0, time.UTC)}
	m := New()
	m.Now = c.now
	m.Configure(s)
	return m, c
}

func TestThresholdWindowAndExpiry(t *testing.T) {
	m, c := newTest(Settings{Enabled: true, Threshold: 3, Window: time.Minute, Duration: 5 * time.Minute})
	var got []Entry
	m.OnQuarantine = func(e Entry) { got = append(got, e) }
	m.Violation("Game.exe", KindPort, "port 8080")
	c.add(70 * time.Second) // first one leaves the window
	m.Violation("game.exe", KindPort, "port 8081")
	m.Violation("game.exe", KindLAN, "192.168.1.1")
	if q, _ := m.Check("game.exe"); q {
		t.Fatal("quarantined below threshold")
	}
	m.Violation("GAME.EXE", KindPort, "port 25")
	q, why := m.Check("Game.exe")
	if !q || !strings.Contains(why, "3 violations") || !strings.Contains(why, "forbidden port") || !strings.Contains(why, "port 25") {
		t.Fatalf("q=%v why=%q", q, why)
	}
	if len(got) != 1 || got[0].Count != 3 {
		t.Fatalf("callback %+v", got)
	}
	// Further violations while quarantined do not extend or re-notify.
	m.Violation("game.exe", KindPort, "x")
	if len(got) != 1 {
		t.Fatal("re-notified")
	}
	c.add(5 * time.Minute)
	if q, _ := m.Check("game.exe"); q {
		t.Fatal("quarantine did not expire")
	}
	if len(m.List()) != 0 {
		t.Fatal("expired entry listed")
	}
}

func TestReleaseWhitelistAndExemptions(t *testing.T) {
	m, _ := newTest(Settings{Enabled: true, Threshold: 1, Whitelist: []string{"Trusted.exe"}})
	for _, app := range []string{"trusted.exe", "Cluckify.exe", "svchost.exe", ""} {
		m.Violation(app, KindInvalid, "x")
		if q, _ := m.Check(app); q {
			t.Errorf("%q must never be quarantined", app)
		}
	}
	m.Violation("bad.exe", KindInvalid, "x")
	if q, _ := m.Check("bad.exe"); !q {
		t.Fatal("not quarantined")
	}
	if !m.Release("BAD.exe") {
		t.Fatal("release")
	}
	if q, _ := m.Check("bad.exe"); q {
		t.Fatal("still quarantined after release")
	}
	// Whitelisting releases an active quarantine.
	m.Violation("bad.exe", KindInvalid, "x")
	m.Configure(Settings{Enabled: true, Threshold: 1, Whitelist: []string{"bad.exe"}})
	if q, _ := m.Check("bad.exe"); q {
		t.Fatal("whitelist did not release")
	}
}

func TestDisabledDoesNothingAndClears(t *testing.T) {
	m, _ := newTest(Settings{Enabled: true, Threshold: 1})
	m.Violation("a.exe", KindPort, "x")
	m.Configure(Settings{Enabled: false})
	if q, _ := m.Check("a.exe"); q {
		t.Fatal("disable must release")
	}
	m.Violation("a.exe", KindPort, "x")
	if q, _ := m.Check("a.exe"); q {
		t.Fatal("disabled manager quarantined")
	}
}

func TestFlood(t *testing.T) {
	m, c := newTest(Settings{Enabled: true, Threshold: 1, Flood: 5})
	for i := 0; i < 5; i++ {
		m.Connection("f.exe")
	}
	if q, _ := m.Check("f.exe"); q {
		t.Fatal("5 is not more than 5")
	}
	c.add(11 * time.Second)
	for i := 0; i < 6; i++ {
		m.Connection("f.exe")
	}
	if q, why := m.Check("f.exe"); !q || !strings.Contains(why, "connection flood") {
		t.Fatalf("flood: %v %q", q, why)
	}
	// Flood off by default.
	m2, _ := newTest(Settings{Enabled: true, Threshold: 1})
	for i := 0; i < 1000; i++ {
		m2.Connection("f.exe")
	}
	if q, _ := m2.Check("f.exe"); q {
		t.Fatal("flood counted while off")
	}
}

func TestSharedClientsAreOnlyWarned(t *testing.T) {
	m, _ := newTest(Settings{Enabled: true, Threshold: 2})
	var got []Entry
	m.OnQuarantine = func(e Entry) { got = append(got, e) }
	for _, app := range []string{"Proxifier.exe", "chrome.exe"} {
		m.Violation(app, KindPort, "port 8080")
		m.Violation(app, KindPort, "port 8080")
		if q, _ := m.Check(app); q {
			t.Fatalf("%s was blocked", app)
		}
	}
	l := m.List()
	if len(l) != 2 || l[0].Blocking || l[1].Blocking || len(got) != 2 || !strings.Contains(got[0].Reason, "not quarantined") {
		t.Fatalf("%+v %+v", l, got)
	}
	// Explicit opt-in blocks them.
	m.Configure(Settings{Enabled: true, Threshold: 2, QuarantineShared: true})
	m.Violation("chrome.exe", KindPort, "x")
	m.Violation("chrome.exe", KindPort, "x")
	if q, _ := m.Check("chrome.exe"); !q {
		t.Fatal("opt-in did not quarantine")
	}
	// Turning the opt-in off again releases them.
	m.Configure(Settings{Enabled: true, Threshold: 2})
	if q, _ := m.Check("chrome.exe"); q {
		t.Fatal("opt-out did not release")
	}
}
