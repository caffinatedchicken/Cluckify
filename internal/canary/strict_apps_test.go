package canary

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func strictFilters(id string) []Filter {
	var fs []Filter
	for _, k := range StrictAppKeys(id) {
		fs = append(fs, Filter{Key: k.Key, Layer: k.Layer, Persistent: k.Persistent, BootTime: k.BootTime,
			Action: "block", Conds: []Cond{{FieldAppID, "==", id}}})
	}
	return fs
}

func strictAppsJournal() *Journal {
	return &Journal{AppMode: ModeStrict, Apps: []AppRule{{Path: `C:\Windows\System32\curl.exe`, AppID: curlID}}}
}

func TestStrictAppKeysArePersistentBootAndDistinctFromSafe(t *testing.T) {
	sk := StrictAppKeys(curlID)
	safe := map[string]bool{}
	for _, k := range AppKeys(curlID) {
		safe[k.Key] = true
	}
	persist, boot := 0, 0
	seen := map[string]bool{}
	for _, k := range sk {
		if safe[k.Key] || seen[k.Key] {
			t.Fatalf("key %s reused", k.Key)
		}
		seen[k.Key] = true
		if k.Persistent {
			persist++
		}
		if k.BootTime {
			boot++
		}
		if k.Persistent && k.BootTime {
			t.Fatal("a filter cannot be both persistent and boot-time")
		}
	}
	if persist != 4 || boot != 2 {
		t.Fatalf("persistent %d boot %d", persist, boot)
	}
	if StrictAppKeys(strings.ToUpper(curlID)) != sk {
		t.Fatal("keys must not depend on case")
	}
}

func TestStrictJournalHashAndModeTamper(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, JournalName)
	j := strictAppsJournal()
	if err := j.Save(p); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadJournal(p); err != nil {
		t.Fatal(err)
	}
	// Changing the policy from Strict to Safe on disk must be detected:
	// otherwise the next start would report "lost" instead of repairing.
	j2, _ := LoadJournal(p)
	h := j2.Hash
	j2.AppMode = ModeSafe
	if j2.hash() == h {
		t.Fatal("app mode is not covered by the hash")
	}
	// Safe journals keep the stage C hash.
	s := &Journal{Apps: strictAppsJournal().Apps}
	if s.hash() != HashFor(ModeNone, "", s.Apps...) {
		t.Fatal("stage C journals must keep their hash")
	}
}

func TestClassAndCheckAppBlock(t *testing.T) {
	none := &Journal{}
	safeApps := &Journal{Apps: strictAppsJournal().Apps}
	strictApps := strictAppsJournal()
	safeCanary := &Journal{Mode: ModeSafe}
	strictCanary := &Journal{Mode: ModeStrict}
	cases := []struct {
		j      *Journal
		class  Mode
		target Mode
		ok     bool
	}{
		{none, ModeNone, ModeSafe, true},
		{none, ModeNone, ModeStrict, true},
		{safeApps, ModeSafe, ModeSafe, true},
		{safeApps, ModeSafe, ModeStrict, false},
		{strictApps, ModeStrict, ModeStrict, true},
		{strictApps, ModeStrict, ModeSafe, false},
		{safeCanary, ModeSafe, ModeStrict, false},
		{strictCanary, ModeStrict, ModeSafe, false},
		{strictCanary, ModeStrict, ModeStrict, true},
	}
	for i, c := range cases {
		if got := c.j.Class(); got != c.class {
			t.Errorf("%d: class %q want %q", i, got, c.class)
		}
		err := CheckAppBlock(c.j, c.target, 0)
		if (err == nil) != c.ok {
			t.Errorf("%d: CheckAppBlock(%q) = %v", i, c.target, err)
		}
	}
	// Unrecorded persistent objects block Safe (something else owns them).
	if CheckAppBlock(none, ModeSafe, 2) == nil {
		t.Error("Safe block allowed on top of unrecorded persistent filters")
	}
	full := &Journal{AppMode: ModeStrict}
	for i := 0; i < MaxApps; i++ {
		full.Apps = append(full.Apps, AppRule{AppID: string(rune('a' + i))})
	}
	if CheckAppBlock(full, ModeStrict, 0) == nil {
		t.Error("more than MaxApps allowed")
	}
}

func TestStrictSetCoversCanaryAndApps(t *testing.T) {
	j := strictAppsJournal()
	j.Mode, j.AppID = ModeStrict, "canary-id"
	set := StrictSet(j)
	if len(set) != 4+6 {
		t.Fatalf("set has %d filters", len(set))
	}
	exp := ExpectedFor(j)
	if len(exp) != len(set) {
		t.Fatalf("ExpectedFor %d vs StrictSet %d", len(exp), len(set))
	}
	for _, b := range set {
		if !b.Spec.Persistent && !b.Spec.BootTime {
			t.Fatalf("dynamic filter %s in the Strict set", b.Spec.Key)
		}
		if b.App && b.AppID != curlID || !b.App && b.AppID != "canary-id" {
			t.Fatalf("wrong app ID on %s", b.Spec.Key)
		}
	}
	// Safe program blocks never enter the persistent set.
	if len(StrictSet(&Journal{Apps: j.Apps})) != 0 {
		t.Fatal("Safe program blocks in the Strict set")
	}
}

func TestOnStartStrictAppsSurviveCrashAndAreRepaired(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	// Crash (Running still true) with all filters intact: nothing lost.
	j := strictAppsJournal()
	j.Running = true
	a, msg := OnStart(j, strictFilters(curlID), now)
	if a != StartVerifyOK || len(j.Apps) != 1 || j.Lost != "" || j.Tamper != "" {
		t.Fatalf("intact: %v %q apps=%d lost=%q tamper=%q", a, msg, len(j.Apps), j.Lost, j.Tamper)
	}
	if !strings.Contains(msg, "curl.exe") || !strings.Contains(msg, "uncleanly") {
		t.Fatalf("message %q", msg)
	}
	// Filters removed by someone else: repair, and record it as an integrity event.
	j = strictAppsJournal()
	a, msg = OnStart(j, strictFilters(curlID)[:3], now)
	if a != StartRepair || len(j.Apps) != 1 || !strings.Contains(j.Tamper, "3 of 6 filters missing") || !j.TamperAt.Equal(now) {
		t.Fatalf("missing: %v %q tamper=%q", a, msg, j.Tamper)
	}
	// Disabled filters enforce nothing: repair too.
	fs := strictFilters(curlID)
	fs[0].Disabled = true
	j = strictAppsJournal()
	if a, _ := OnStart(j, fs, now); a != StartRepair || !strings.Contains(j.Tamper, "DISABLED") {
		t.Fatalf("disabled: %v %q", a, j.Tamper)
	}
	// Safe program blocks are still reported lost (stage C behaviour).
	j = &Journal{Apps: strictAppsJournal().Apps}
	if a, _ := OnStart(j, nil, now); a != StartReportLost || len(j.Apps) != 0 {
		t.Fatalf("safe: %v apps=%d", a, len(j.Apps))
	}
}

func TestCheckStrictIgnoresSafeAndCountsBoth(t *testing.T) {
	if r, _ := CheckStrict(&Journal{Apps: strictAppsJournal().Apps}, nil); r {
		t.Fatal("Safe journal needs no Strict repair")
	}
	fs := strictFilters(curlID)[1:]
	fs[0].Disabled = true
	r, msg := CheckStrict(strictAppsJournal(), fs)
	if !r || !strings.Contains(msg, "1 of 6 filters missing and 1 DISABLED") {
		t.Fatalf("%v %q", r, msg)
	}
}

func TestRecoverClearsStrictApps(t *testing.T) {
	st := &fakeStore{j: strictAppsJournal()}
	w := &fakeWFP{n: 8}
	r := Recover(st, w, false, time.Now(), "test")
	if r.Code != RecoverOK {
		t.Fatalf("code %d %v", r.Code, r.Lines)
	}
	if len(st.j.Apps) != 0 || st.j.AppMode != ModeNone || st.j.Class() != ModeNone {
		t.Fatal("emergency recovery must clear Strict program blocks, or the service would re-create them")
	}
}

func TestRecoverKeepsUnacknowledgedWarnings(t *testing.T) {
	at := time.Date(2026, 12, 18, 14, 49, 47, 0, time.UTC)
	j := strictAppsJournal()
	j.Tamper, j.TamperAt = "Strict Lockdown (curl.exe): 1 of 6 filters missing – repaired", at
	j.Lost, j.LostApps, j.LostAt = "earlier loss", []string{`C:\x\a.exe`}, at
	st := &fakeStore{j: j}
	if r := Recover(st, &fakeWFP{n: 8}, false, time.Now(), "test"); r.Code != RecoverOK {
		t.Fatalf("code %d %v", r.Code, r.Lines)
	}
	if st.j.Tamper == "" || !st.j.TamperAt.Equal(at) || st.j.Lost == "" || len(st.j.LostApps) != 1 {
		t.Fatalf("warnings dropped by emergency removal: %+v", st.j)
	}
	if len(st.j.Apps) != 0 || st.j.Class() != ModeNone {
		t.Fatal("rules must still be cleared")
	}
}
