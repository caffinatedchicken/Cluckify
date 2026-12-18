package canary

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const ffID = `\device\harddiskvolume3\program files\mozilla firefox\firefox.exe`

func proxyRule(ep string) AppRule {
	return AppRule{Path: `C:\Program Files\Mozilla Firefox\firefox.exe`, AppID: ffID, Kind: KindProxy, Endpoint: ep}
}

// liveProxyFilters builds the filters as WFP would report them back.
func liveProxyFilters(id, ep string, strict bool) []Filter {
	addr, port, _ := endpointParts(ep)
	var fs []Filter
	for _, k := range ProxyKeys(id, ep, strict) {
		f := Filter{Key: k.Key, Layer: k.Layer, Persistent: k.Persistent, BootTime: k.BootTime, Action: "block",
			Conds: []Cond{{FieldAppID, "==", id}}}
		if k.Permit {
			f.Action = "permit"
			f.Conds = append(f.Conds, Cond{FieldRemoteAddr, "==", addr.String()}, Cond{FieldRemotePort, "==", port}, Cond{FieldProtocol, "==", "6"})
		}
		fs = append(fs, f)
	}
	return fs
}

func TestValidateEndpoint(t *testing.T) {
	ok := map[string]string{"127.0.0.1:3686": "127.0.0.1:3686", " 127.0.0.1:0080 ": "127.0.0.1:80", "[::1]:3687": "[::1]:3687"}
	for in, want := range ok {
		got, err := ValidateEndpoint(in)
		if err != nil || got != want {
			t.Errorf("%q → %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:3686", "192.168.1.2:3686", "127.0.0.2:3686", "localhost:3686", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1", "[fe80::1%eth0]:3686", "1.1.1.1:53", "[2001:db8::1]:3686", "[::]:3686"} {
		if _, err := ValidateEndpoint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestProxyKeysShape(t *testing.T) {
	for _, strict := range []bool{false, true} {
		ks := ProxyKeys(ffID, "127.0.0.1:3686", strict)
		permits, blocks, boot, persistent := 0, 0, 0, 0
		seen := map[string]bool{}
		for _, k := range ks {
			if seen[k.Key] {
				t.Fatal("duplicate key")
			}
			seen[k.Key] = true
			switch {
			case k.Permit:
				permits++
				if k.Remote != "127.0.0.1:3686" || k.Layer != LayerConnectV4 || k.BootTime {
					t.Fatalf("bad permit %+v", k)
				}
			case k.BootTime:
				boot++
			default:
				blocks++
			}
			if k.Persistent {
				persistent++
			}
		}
		if permits != 1 || blocks != 4 {
			t.Fatalf("strict=%v: %d permits %d blocks", strict, permits, blocks)
		}
		if strict && (boot != 2 || persistent != 5) || !strict && (boot != 0 || persistent != 0) {
			t.Fatalf("strict=%v: boot %d persistent %d", strict, boot, persistent)
		}
	}
	// IPv6 endpoint: the permit sits on the v6 layer.
	for _, k := range ProxyKeys(ffID, "[::1]:3686", false) {
		if k.Permit && k.Layer != LayerConnectV6 {
			t.Fatal("v6 permit on the wrong layer")
		}
	}
	// A different endpoint gives different keys (no stale permit on re-bind).
	a, b := ProxyKeys(ffID, "127.0.0.1:3686", false), ProxyKeys(ffID, "127.0.0.1:3687", false)
	for i := range a {
		if a[i].Key == b[i].Key {
			t.Fatal("keys do not depend on the endpoint")
		}
	}
}

func TestScopeAcceptsOnlyTheExactPermit(t *testing.T) {
	j := &Journal{Apps: []AppRule{proxyRule("127.0.0.1:3686")}}
	good := liveProxyFilters(ffID, "127.0.0.1:3686", false)
	if p := Scope(j, "canary", good); len(p) != 0 {
		t.Fatalf("good set rejected: %v", p)
	}
	mutate := func(name string, f func(fs []Filter)) {
		fs := liveProxyFilters(ffID, "127.0.0.1:3686", false)
		f(fs)
		if len(Scope(j, "canary", fs)) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	permit := func(fs []Filter) *Filter {
		for i := range fs {
			if fs[i].Action == "permit" {
				return &fs[i]
			}
		}
		t.Fatal("no permit")
		return nil
	}
	mutate("other port", func(fs []Filter) { permit(fs).Conds[2].Value = "3687" })
	mutate("other address", func(fs []Filter) { permit(fs).Conds[1].Value = "1.1.1.1" })
	mutate("UDP", func(fs []Filter) { permit(fs).Conds[3].Value = "17" })
	mutate("hard permit", func(fs []Filter) { permit(fs).Hard = true })
	mutate("missing port condition", func(fs []Filter) { p := permit(fs); p.Conds = p.Conds[:3] })
	mutate("extra condition", func(fs []Filter) {
		p := permit(fs)
		p.Conds = append(p.Conds, Cond{"IP_LOCAL_PORT", "==", "50000"})
	})
	mutate("permit for another program", func(fs []Filter) { permit(fs).Conds[0].Value = curlID })
	mutate("permit on accept layer", func(fs []Filter) { permit(fs).Layer = LayerRecvV4 })
	mutate("permit on v6 layer for a v4 endpoint", func(fs []Filter) { permit(fs).Layer = LayerConnectV6 })
	mutate("system-wide block", func(fs []Filter) { fs[0].Conds = nil })
	// A permit with no binding in the journal at all.
	if len(Scope(&Journal{}, "canary", good)) == 0 {
		t.Error("permit without a binding accepted")
	}
}

func TestCompareSpecsDistinguishesPermit(t *testing.T) {
	exp := ProxyKeys(ffID, "127.0.0.1:3686", false)
	live := liveProxyFilters(ffID, "127.0.0.1:3686", false)
	if p := CompareSpecs(exp, live); p.Present != len(exp) {
		t.Fatalf("present %d of %d", p.Present, len(exp))
	}
	for i := range live {
		if live[i].Action == "permit" {
			live[i].Action = "block" // a block where the permit should be
		}
	}
	if p := CompareSpecs(exp, live); len(p.Missing) != 1 {
		t.Fatalf("block in place of the permit not detected: %+v", p)
	}
}

func TestProxyRulesInJournal(t *testing.T) {
	j := &Journal{AppMode: ModeStrict, Apps: []AppRule{proxyRule("127.0.0.1:3686"), {Path: `C:\Windows\System32\curl.exe`, AppID: curlID}}}
	set := StrictSet(j)
	if len(set) != 7+6 {
		t.Fatalf("strict set %d", len(set))
	}
	permits := 0
	for _, b := range set {
		if b.Spec.Permit {
			permits++
			if b.AppID != ffID {
				t.Fatal("permit bound to the wrong program")
			}
		}
	}
	if permits != 1 {
		t.Fatalf("%d permits", permits)
	}
	// Hash: the endpoint is covered (moving a binding to another endpoint on
	// disk must fail the integrity check); stage C/D rules keep their hash.
	h := j.hash()
	j.Apps[0].Endpoint = "127.0.0.1:3687"
	if j.hash() == h {
		t.Fatal("endpoint not covered by the hash")
	}
	old := &Journal{Apps: []AppRule{{Path: `C:\Windows\System32\curl.exe`, AppID: curlID}}}
	if old.hash() != HashFor(ModeNone, "", old.Apps...) {
		t.Fatal("block journals must keep their hash")
	}
}

func TestSafeProxyBindingsLostAndKeptForReapply(t *testing.T) {
	j := &Journal{Apps: []AppRule{proxyRule("127.0.0.1:3686")}, Running: true}
	a, _ := OnStart(j, nil, time.Now())
	if a != StartReportLost || len(j.Apps) != 0 || len(j.LostRules) != 1 || j.LostRules[0].Endpoint != "127.0.0.1:3686" {
		t.Fatalf("%v apps=%d lost=%+v", a, len(j.Apps), j.LostRules)
	}
}

func TestIdentityChanged(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.exe")
	os.WriteFile(p, []byte("version 1"), 0o600)
	sum, size, mod, err := Identity(p)
	if err != nil {
		t.Fatal(err)
	}
	r := AppRule{Path: p, Kind: KindProxy, SHA256: sum, Size: size, ModTime: mod}
	if c, _ := IdentityChanged(r); c {
		t.Fatal("unchanged file reported")
	}
	// Same size, new content, new time: detected by the hash.
	os.WriteFile(p, []byte("version 2"), 0o600)
	os.Chtimes(p, mod.Add(time.Hour), mod.Add(time.Hour))
	if c, why := IdentityChanged(r); !c || !strings.Contains(why, "changed") {
		t.Fatalf("changed file not reported: %q", why)
	}
	// Touched but identical content: not a change.
	os.WriteFile(p, []byte("version 1"), 0o600)
	os.Chtimes(p, mod.Add(2*time.Hour), mod.Add(2*time.Hour))
	if c, _ := IdentityChanged(r); c {
		t.Fatal("identical content reported as changed")
	}
	os.Remove(p)
	if c, _ := IdentityChanged(r); !c {
		t.Fatal("missing file not reported")
	}
}

func TestMarkBindingRemoved(t *testing.T) {
	w := IdentityWarning("MANTRA.exe", "127.0.0.1:3687", "program file cannot be read")
	got := MarkBindingRemoved(w, `C:\Users\x\Desktop\234\MANTRA-0.55\MANTRA.exe`)
	if strings.Contains(got, "still applies") || !strings.Contains(got, "has since been removed") || !strings.Contains(got, "cannot be read") {
		t.Fatalf("not rewritten: %q", got)
	}
	if MarkBindingRemoved(w, `C:\other\curl.exe`) != w {
		t.Fatal("warning for another program was changed")
	}
	if MarkBindingRemoved("filter deleted", `C:\x\MANTRA.exe`) != "filter deleted" {
		t.Fatal("unrelated warning was changed")
	}
}
