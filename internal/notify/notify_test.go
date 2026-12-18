package notify

import (
	"fmt"
	"testing"
	"time"
)

func summary(n Notice, k int) Notice {
	n.Title = fmt.Sprintf("%s (x%d)", n.Title, k)
	return n
}

func TestRepeatsAreGroupedIntoOneSummary(t *testing.T) {
	g := New(summary)
	t0 := time.Unix(1000, 0)
	for i := 0; i < 50; i++ {
		g.Add(Notice{Cat: Security, Key: "ban", Title: "Quarantine", Text: fmt.Sprint(i)}, t0.Add(time.Duration(i)*time.Second/10))
	}
	n, ok := g.Next(t0)
	if !ok || n.Text != "0" {
		t.Fatalf("first: %v %+v", ok, n)
	}
	// Nothing more within the window: 49 repeats are waiting, not shown.
	for s := 1; s < 60; s += 5 {
		if _, ok := g.Next(t0.Add(time.Duration(s) * time.Second)); ok {
			t.Fatalf("pop-up at +%ds: flooding", s)
		}
	}
	n, ok = g.Next(t0.Add(61 * time.Second))
	if !ok || n.Title != "Quarantine (x49)" || n.Text != "49" {
		t.Fatalf("summary: %v %+v", ok, n)
	}
	if g.Pending() != 0 {
		t.Fatalf("pending %d", g.Pending())
	}
}

func TestGapAndCriticalFirst(t *testing.T) {
	g := New(summary)
	t0 := time.Unix(1000, 0)
	g.Add(Notice{Cat: Info, Key: "a", Title: "a"}, t0)
	g.Add(Notice{Cat: Info, Key: "b", Title: "b"}, t0)
	g.Add(Notice{Cat: Critical, Key: "lost", Title: "lost"}, t0)
	n, _ := g.Next(t0)
	if n.Title != "lost" {
		t.Fatalf("critical must come first, got %q", n.Title)
	}
	if _, ok := g.Next(t0.Add(time.Second)); ok {
		t.Fatal("gap not kept")
	}
	if n, ok := g.Next(t0.Add(DefaultGap)); !ok || n.Title != "a" {
		t.Fatalf("got %v %+v", ok, n)
	}
}

func TestCriticalNeverDroppedWhenFull(t *testing.T) {
	g := New(summary)
	t0 := time.Unix(1000, 0)
	g.Add(Notice{Cat: Critical, Key: "crit", Title: "crit"}, t0)
	for i := 0; i < 100; i++ {
		g.Add(Notice{Cat: Blocked, Key: fmt.Sprint("b", i), Title: "b"}, t0)
	}
	if len(g.queue) > maxQueue || g.queue[0].Title != "crit" || g.Dropped == 0 {
		t.Fatalf("queue %d first %q dropped %d", len(g.queue), g.queue[0].Title, g.Dropped)
	}
}

func TestPrefsAreIndependent(t *testing.T) {
	p := Prefs{Critical: true}
	if p.Allows(Info) || p.Allows(Blocked) || p.Allows(Security) || !p.Allows(Critical) {
		t.Fatal("critical must not depend on the ordinary categories")
	}
}
