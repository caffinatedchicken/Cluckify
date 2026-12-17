package learn

import (
	"testing"
	"time"
)

func TestRecorder(t *testing.T) {
	r := New()
	var news []Item
	r.OnNew = func(i Item) { news = append(news, i) }
	r.Observe("p", "Chrome.exe", "Example.com", 443, false)
	r.Observe("p", "chrome.exe", "example.com", 443, false)
	r.Observe("p", "game.exe", "x.example", 8080, true)
	r.Observe("p", "game.exe", "x.example", 8080, true)
	l := r.List()
	if len(l) != 2 || !l[0].Blocked || l[0].Count != 2 || l[1].Count != 2 {
		t.Fatalf("%+v", l)
	}
	if len(news) != 1 || news[0].App != "game.exe" {
		t.Fatalf("OnNew %+v", news)
	}
	g := r.Gen()
	r.Remove(l[0])
	if len(r.List()) != 1 || r.Gen() == g {
		t.Fatal("remove")
	}
	r.Clear("other")
	if len(r.List()) != 1 {
		t.Fatal("clear of another profile removed items")
	}
	r.Clear("")
	if len(r.List()) != 0 {
		t.Fatal("clear")
	}
}

func TestBounded(t *testing.T) {
	r := New()
	base := time.Now()
	n := 0
	r.Now = func() time.Time { n++; return base.Add(time.Duration(n) * time.Millisecond) }
	for i := 0; i < MaxItems+50; i++ {
		r.Observe("p", "a.exe", "h", i+1, false)
	}
	l := r.List()
	if len(l) != MaxItems {
		t.Fatalf("%d items", len(l))
	}
	for _, it := range l {
		if it.Port <= 50 {
			t.Fatalf("oldest item %d kept", it.Port)
		}
	}
}

func TestRuleFor(t *testing.T) {
	r := RuleFor(Item{App: "Proxifier.exe", Host: "a.example", Port: 8443}, "allow")
	if r.App != "" || r.Host != "a.example" || r.Ports != "8443" || r.Validate() != nil {
		t.Fatalf("%+v", r)
	}
	if RuleFor(Item{App: "game.exe", Host: "h", Port: 1}, "block").App != "game.exe" {
		t.Fatal("app dropped")
	}
}
