package svcproto

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParseRequestOnlyKnownOps(t *testing.T) {
	for _, ok := range []string{`{"v":1,"op":"ping"}`, `{"v":1,"op":"status"}`, `{"v":1,"op":"canary-safe"}`, `{"v":1,"op":"canary-strict"}`, `{"v":1,"op":"canary-remove"}`,
		`{"v":1,"op":"app-block","path":"C:\\Windows\\System32\\curl.exe"}`, `{"v":1,"op":"app-unblock","path":"C:\\x\\a.exe"}`} {
		if _, err := ParseRequest([]byte(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	bad := []string{
		``,
		`{"v":2,"op":"status"}`,
		`{"v":1,"op":"addRule"}`,
		`{"v":1,"op":"unlock"}`,
		`{"v":1,"op":"canary-safe","path":"C:\\Windows\\explorer.exe"}`, // no caller-chosen paths
		`{"v":1,"op":"canary"}`,
		`{"v":1,"op":"app-block"}`,                 // path required
		`{"v":1,"op":"status","path":"C:\\x.exe"}`, // only app ops carry a path
		`{"v":1,"op":"app-block","path":"` + strings.Repeat("a", MaxPathLen+1) + `"}`,
		`{"v":1,"op":"status","rule":{}}`, // unknown field
		`{"v":1,"op":"status"} {"v":1,"op":"ping"}`,
		`not json`,
		`{"v":1,"op":"status"` + strings.Repeat(" ", MaxRequestBytes) + `}`,
	}
	for _, b := range bad {
		if _, err := ParseRequest([]byte(b)); !errors.Is(err, ErrBadRequest) {
			t.Errorf("accepted %q (%v)", b[:min(len(b), 40)], err)
		}
	}
	if r, err := ParseRequest(EncodeRequest(OpStatus)); err != nil || r.Op != OpStatus {
		t.Fatal("round trip")
	}
	if IsWriteOp(OpStatus) || IsWriteOp(OpPing) || !IsWriteOp(OpCanarySafe) || !IsWriteOp(OpCanaryStrict) || !IsWriteOp(OpCanaryRemove) || !IsWriteOp(OpAppBlock) || !IsWriteOp(OpAppUnblock) {
		t.Fatal("write-op classification")
	}
}

func TestSummarize(t *testing.T) {
	provs := []ProviderRec{
		{Key: "{" + strings.ToUpper(ProviderKey) + "}", Name: "CLUCKIFY"},
		{Key: "aaaa", Name: "ProtonVPN Provider", Persistent: true},
		{Key: "bbbb", Name: "Microsoft Windows WFP Built-in TCP Templates provider"},
		{Key: "cccc", Name: "Windows Firewall IPsec Provider"},
		{Key: "dddd", Name: "Some AV"},
	}
	subs := []SublayerRec{{Key: "s1", Provider: "aaaa"}, {Key: "s2", Provider: ProviderKey}, {Key: "s3"}}
	filters := []FilterRec{
		{Provider: "aaaa", Action: ActBlock, Persistent: true},
		{Provider: "aaaa", Action: ActPermit},
		{Provider: "aaaa", Action: ActPermit, Hard: true},
		{Provider: "", Action: ActBlock, BootTime: true},
		{Provider: "dddd", Action: ActOther},
		{Provider: "eeee", Action: ActBlock}, // provider not enumerated
	}
	s := Summarize(provs, subs, filters)
	if s.TotalFilters != 6 || s.TotalSublayers != 3 {
		t.Fatalf("%+v", s)
	}
	if s.Providers[0].Kind != KindCluckify || s.CluckifyObjects != 2 { // provider + 1 sublayer
		t.Fatalf("cluckify: %+v objects=%d", s.Providers[0], s.CluckifyObjects)
	}
	var pv ProviderInfo
	for _, p := range s.Providers {
		if p.Kind == KindProtonVPN {
			pv = p
		}
	}
	if pv.Filters != 3 || pv.Block != 1 || pv.Permit != 2 || pv.HardPermit != 1 || pv.PersistentF != 1 || pv.Sublayers != 1 {
		t.Fatalf("protonvpn: %+v", pv)
	}
	if !s.Has(KindProtonVPN) || !s.Has(KindWinFW) || !s.Has(KindNone) || s.Has(KindWireGuard) {
		t.Fatal("Has")
	}
	b, err := json.Marshal(Response{V: Version, OK: true, Stage: Stage, Status: &Status{WFP: s}})
	if err != nil || len(b) > MaxResponseBytes {
		t.Fatal(err)
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]Kind{
		"WireGuard provider":        KindWireGuard,
		"OpenVPN WFP":               KindOpenVPN,
		"Windows Defender Firewall": KindWinFW,
		"Microsoft Corporation":     KindMicrosoft,
		"Proton VPN":                KindProtonVPN,
		"Acme":                      KindOther,
	}
	for name, want := range cases {
		if got := Classify("x", name, ""); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestStageDOps(t *testing.T) {
	if !IsWriteOp(OpAppBlockStrict) || !IsWriteOp(OpAck) {
		t.Fatal("strict block and ack must need elevation")
	}
	if _, err := ParseRequest(EncodeRequestPath(OpAppBlockStrict, `C:\x\a.exe`)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRequest(EncodeRequest(OpAppBlockStrict)); err == nil {
		t.Fatal("strict block without a path accepted")
	}
	if _, err := ParseRequest(EncodeRequest(OpAck)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRequest(EncodeRequestPath(OpAck, `C:\x\a.exe`)); err == nil {
		t.Fatal("ack with a path accepted")
	}
}

func TestRedirectors(t *testing.T) {
	w := &WFPSummary{Providers: []ProviderInfo{{Name: "Proxifier Provider", Filters: 8}, {Name: "Adguard Provider"}, {Name: "ProtonVPN Dynamic Provider", Filters: 34}, {Name: "WinDivert"}}}
	a, i := w.Redirectors()
	if len(a) != 1 || a[0] != "Proxifier Provider" || len(i) != 2 {
		t.Fatalf("active %v idle %v", a, i)
	}
}

func TestRedirectorsRunning(t *testing.T) {
	w := &WFPSummary{Providers: []ProviderInfo{{Name: "Proxifier Provider", Filters: 8}, {Name: "Internet Download Manager Provider", Filters: 8}, {Name: "WinDivert", Filters: 2}}}
	// Proxifier closed (filters still registered), IDM running, WinDivert in use.
	a, i := w.RedirectorsRunning(map[string]bool{"idman.exe": true})
	if len(a) != 2 || a[0] != "Internet Download Manager Provider" || a[1] != "WinDivert" || len(i) != 1 || i[0] != "Proxifier Provider" {
		t.Fatalf("active %v idle %v", a, i)
	}
	if a, _ := w.RedirectorsRunning(map[string]bool{"proxifier.exe": true}); len(a) != 2 || a[0] != "Proxifier Provider" {
		t.Fatalf("running Proxifier not active: %v", a)
	}
}

func TestSummarizeHardLoopback(t *testing.T) {
	provs := []ProviderRec{{Key: "{94ac8f7b-9db3-4769-bf22-d59ea5f9c9ec}", Name: "ProtonVPN Dynamic Provider"}, {Key: ProviderKey, Name: "CLUCKIFY"}}
	fs := []FilterRec{
		{Provider: "94ac8f7b-9db3-4769-bf22-d59ea5f9c9ec", Action: ActPermit, Hard: true, LoopbackConnect: true, Name: "ProtonVPN permit IPv4 loopback"},
		{Provider: "94ac8f7b-9db3-4769-bf22-d59ea5f9c9ec", Action: ActPermit, Hard: false, LoopbackConnect: true, Name: "soft one"},
		{Provider: ProviderKey, Action: ActPermit, Hard: true, LoopbackConnect: true, Name: "ours"},
	}
	s := Summarize(provs, nil, fs)
	if len(s.HardLoopback) != 1 || s.HardLoopback[0] != "ProtonVPN permit IPv4 loopback (ProtonVPN Dynamic Provider)" {
		t.Fatalf("%v", s.HardLoopback)
	}
}
