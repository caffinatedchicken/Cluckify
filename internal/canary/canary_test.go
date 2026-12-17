package canary

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const appID = `\device\harddiskvolume3\program files\cluckify\canary\cluckify-canary-does-not-exist.exe`

func live(m Mode) []Filter {
	var fs []Filter
	for _, e := range Expected(m) {
		fs = append(fs, Filter{Key: e.Key, Layer: e.Layer, Action: "block", Persistent: e.Persistent, BootTime: e.BootTime,
			Conds: []Cond{{FieldAppID, "==", appID}}})
	}
	return fs
}

func TestScopeAcceptsOnlyTheCanary(t *testing.T) {
	for _, m := range []Mode{ModeSafe, ModeStrict} {
		if p := ScopeProblems(live(m), appID); len(p) != 0 {
			t.Fatalf("%s: %v", m, p)
		}
	}
	bad := []Filter{
		{Key: "a", Layer: LayerConnectV4, Action: "block"},                                                            // no condition = system-wide
		{Key: "b", Layer: LayerConnectV4, Action: "block", Conds: []Cond{{FieldAppID, "==", `\device\x\chrome.exe`}}}, // real app
		{Key: "c", Layer: LayerConnectV4, Action: "permit", Conds: []Cond{{FieldAppID, "==", appID}}},
		{Key: "d", Layer: LayerConnectV4, Action: "block", Hard: true, Conds: []Cond{{FieldAppID, "==", appID}}},
		{Key: "e", Layer: "OUTBOUND_TRANSPORT_V4", Action: "block", Conds: []Cond{{FieldAppID, "==", appID}}},
		{Key: "f", Layer: LayerConnectV4, Action: "block", Conds: []Cond{{FieldAppID, "==", appID}, {"IP_REMOTE_PORT", "==", "443"}}},
	}
	p := ScopeProblems(bad, appID)
	for _, k := range []string{"filter a", "filter b", "filter c", "filter d", "filter e", "filter f"} {
		if !strings.Contains(strings.Join(p, "\n"), k) {
			t.Errorf("%s not flagged: %v", k, p)
		}
	}
	// An empty canary ID never validates anything.
	if len(ScopeProblems(live(ModeSafe), "")) == 0 {
		t.Fatal("empty canary app ID accepted")
	}
}

func TestCompare(t *testing.T) {
	p := Compare(ModeStrict, live(ModeStrict))
	if p.Present != 4 || len(p.Missing) != 0 || len(p.Extra) != 0 {
		t.Fatalf("%+v", p)
	}
	fs := live(ModeStrict)[1:]
	fs = append(fs, live(ModeSafe)[0])
	p = Compare(ModeStrict, fs)
	if len(p.Missing) != 1 || p.Missing[0] != StrictV4Key || len(p.Extra) != 1 {
		t.Fatalf("%+v", p)
	}
	// A persistent filter whose key matches but which is not persistent does not count.
	fs = live(ModeStrict)
	fs[0].Persistent = false
	if p := Compare(ModeStrict, fs); len(p.Missing) != 1 {
		t.Fatalf("%+v", p)
	}
}

func TestJournalRoundTripAndIntegrity(t *testing.T) {
	path := filepath.Join(t.TempDir(), JournalName)
	j, err := LoadJournal(path)
	if err != nil || j.Mode != ModeNone {
		t.Fatal(j, err)
	}
	j = &Journal{Mode: ModeStrict, AppID: appID, Applied: time.Now().UTC()}
	if err := j.Save(path); err != nil {
		t.Fatal(err)
	}
	j2, err := LoadJournal(path)
	if err != nil || j2.Mode != ModeStrict || j2.AppID != appID {
		t.Fatal(j2, err)
	}
	b, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(b), "canary-does-not-exist", "chrome", 1)), 0o600)
	if _, err := LoadJournal(path); err == nil {
		t.Fatal("tampered journal accepted")
	}
}

func TestOnStart(t *testing.T) {
	now := time.Now()
	// Strict, all present, clean stop.
	j := &Journal{Mode: ModeStrict, AppID: appID}
	if a, _ := OnStart(j, live(ModeStrict), now); a != StartVerifyOK || !j.Running {
		t.Fatal(a)
	}
	// Strict, filters present but disabled by Windows → repair, never "intact".
	j = &Journal{Mode: ModeStrict, AppID: appID}
	dis := live(ModeStrict)
	dis[0].Disabled, dis[1].Disabled = true, true
	if a, msg := OnStart(j, dis, now); a != StartRepair || !strings.Contains(msg, "DISABLED") {
		t.Fatal(a, msg)
	}
	// Strict, filters gone (e.g. removed outside CLUCKIFY) → repair, reported.
	j = &Journal{Mode: ModeStrict, AppID: appID, Running: true}
	if a, msg := OnStart(j, nil, now); a != StartRepair || !strings.Contains(msg, "4 of 4") {
		t.Fatal(a, msg)
	}
	// Safe after crash → reported, never silently re-applied.
	j = &Journal{Mode: ModeSafe, AppID: appID, Running: true}
	a, msg := OnStart(j, nil, now)
	if a != StartReportLost || j.Mode != ModeNone || j.Lost == "" || !strings.Contains(msg, "uncleanly") || !strings.Contains(msg, "NOT re-applied") {
		t.Fatal(a, msg, j)
	}
	// Safe after a clean stop → also reported (the restriction still disappeared).
	j = &Journal{Mode: ModeSafe, AppID: appID}
	if a, msg := OnStart(j, nil, now); a != StartReportLost || strings.Contains(msg, "uncleanly") {
		t.Fatal(a, msg)
	}
	// Nothing configured.
	j = &Journal{}
	if a, _ := OnStart(j, nil, now); a != StartNothing {
		t.Fatal(a)
	}
}
