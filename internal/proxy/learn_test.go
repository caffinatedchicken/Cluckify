package proxy

import (
	"sync"
	"testing"

	"github.com/caffinatedchicken/Cluckify/internal/rules"
)

type obs struct {
	mu   sync.Mutex
	seen []string
}

func (o *obs) Observe(profile, app, host string, port int, blocked bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	s := profile + "|" + app + "|" + host
	if blocked {
		s += "|blocked"
	}
	o.seen = append(o.seen, s)
}

func (o *obs) list() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.seen...)
}

func TestLearningRecordsOnlyDefaultDecisions(t *testing.T) {
	// LOCKDOWN-like: deny by default, one explicit allow rule.
	s, addr := startProxy(t, rules.Block, []rules.Rule{{ID: "ok", Enabled: true, Action: rules.Allow, Host: "127.0.0.1"}})
	_, _, port := origin(t)
	o := &obs{}
	s.SetObserver(o)
	s.SetSettings(Settings{Profile: "P", Learning: true})
	if body, rep, err := socksGet(addr, "127.0.0.1", port, "/a"); err != nil || rep != 0 || body != "hello /a" {
		t.Fatalf("allowed by rule: %q %d %v", body, rep, err)
	}
	if _, rep, _ := socksGet(addr, "unknown.example", 443, "/"); rep == 0 {
		t.Fatal("default deny not enforced")
	}
	waitFor(t, func() bool { return len(o.list()) == 1 })
	if got := o.list()[0]; got != "P|test.exe|unknown.example|blocked" {
		t.Fatalf("recorded %q", got)
	}
	// Learning off: nothing recorded.
	s.SetSettings(Settings{Profile: "P"})
	socksGet(addr, "other.example", 443, "/")
	if len(o.list()) != 1 {
		t.Fatal("recorded with learning off")
	}
}
