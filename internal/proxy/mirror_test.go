package proxy

import (
	"strings"
	"testing"

	"github.com/caffinatedchicken/Cluckify/internal/mirror"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
)

func TestMirrorBlocksConfusablesAndWarnsOnTheRest(t *testing.T) {
	mon := monitor.New(50)
	s := New(mon, rules.NewEngine(rules.Allow, nil))
	var h mirror.Holder
	h.Set(mirror.New([]string{"mitid.dk", "microsoft.com"}, []string{"burger.dk"}))
	s.SetMirror(&h)

	conn := func(host string) *monitor.Conn {
		return &monitor.Conn{PID: 7, App: "firefox.exe", Host: host, Port: 443}
	}
	// Confusable characters: refused with the reason.
	if b, why := s.authorize(conn("rnicrosoft.com")); !b || !strings.HasPrefix(why, ReasonMirror) || !strings.Contains(why, `"rn" looks like "m"`) {
		t.Fatalf("rnicrosoft.com: %v %q", b, why)
	}
	// The name used elsewhere: allowed, but reported.
	if b, why := s.authorize(conn("mitid-dk.com")); b {
		t.Fatalf("mitid-dk.com refused without block-all: %q", why)
	}
	// The real domains and approved names pass silently.
	for _, host := range []string{"mitid.dk", "login.microsoft.com", "burger.dk", "example.com"} {
		if b, why := s.authorize(conn(host)); b {
			t.Fatalf("%s refused: %q", host, why)
		}
	}
	var kinds []string
	for _, e := range mon.DrainEvents() {
		if e.Kind == monitor.EventMirror {
			kinds = append(kinds, e.Message)
		}
	}
	if len(kinds) != 2 || !strings.HasSuffix(kinds[0], "– blocked") || !strings.HasSuffix(kinds[1], "– allowed, be careful") {
		t.Fatalf("events: %q", kinds)
	}
	// The same look-alike again within 10 minutes: no second notice.
	s.authorize(conn("rnicrosoft.com"))
	for _, e := range mon.DrainEvents() {
		if e.Kind == monitor.EventMirror {
			t.Fatalf("repeated notice: %q", e.Message)
		}
	}

	// Block all: the name look-alike is refused too.
	c := mirror.New([]string{"mitid.dk"}, nil)
	c.BlockAll = true
	h.Set(c)
	if b, _ := s.authorize(conn("mitid-dk.net")); !b {
		t.Fatal("block all did not refuse mitid-dk.net")
	}
	// Off: nothing checked.
	h.Set(nil)
	if b, _ := s.authorize(conn("rnitid.dk")); b {
		t.Fatal("refused while CLUCKMIRROR is off")
	}
}

func TestHardDenyStillComesFirst(t *testing.T) {
	// CLUCKMIRROR sits after HARD DENY: a hard-denied look-alike reports HARD DENY.
	s := New(monitor.New(10), rules.NewEngine(rules.Allow, nil))
	s.SetHardDeny(rules.NewEngine(rules.Allow, []rules.Rule{{ID: "h", Enabled: true, Action: rules.Block, Host: "rnitid.dk"}}))
	var h mirror.Holder
	h.Set(mirror.New([]string{"mitid.dk"}, nil))
	s.SetMirror(&h)
	if b, why := s.authorize(&monitor.Conn{PID: 7, App: "x.exe", Host: "rnitid.dk", Port: 443}); !b || !strings.HasPrefix(why, ReasonHardDeny) {
		t.Fatalf("%v %q", b, why)
	}
}
