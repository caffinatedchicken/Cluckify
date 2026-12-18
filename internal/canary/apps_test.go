package canary

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const curlID = `\device\harddiskvolume3\windows\system32\curl.exe`

func appFilters(id string) []Filter {
	var fs []Filter
	for _, k := range AppKeys(id) {
		fs = append(fs, Filter{Key: k.Key, Layer: k.Layer, Action: "block", Conds: []Cond{{FieldAppID, "==", id}}})
	}
	return fs
}

func TestValidateAppPath(t *testing.T) {
	inst, win := `C:\Program Files\CLUCKIFY`, `C:\Windows`
	ok := map[string]string{
		`C:\Windows\System32\curl.exe`:         `C:\Windows\System32\curl.exe`,
		`c:/Users/me/Downloads/./tool.EXE`:     `C:\Users\me\Downloads\tool.EXE`,
		`D:\Games\svchost.exe`:                 `D:\Games\svchost.exe`, // not under Windows: may be malware, allowed
		`C:\Program Files\Mozilla\firefox.exe`: `C:\Program Files\Mozilla\firefox.exe`,
	}
	for in, want := range ok {
		got, err := ValidateAppPath(in, inst, win)
		if err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	bad := []string{
		``, `curl.exe`, `\\server\share\a.exe`, `C:\Windows\System32\svchost.exe`, `C:\WINDOWS\explorer.exe`,
		`C:\Program Files\CLUCKIFY\anything.exe`, `D:\x\Cluckify.exe`, `C:\x\cluckify-svc.exe`,
		`C:\x\..\Windows\System32\lsass.exe`, `C:\x\notes.txt`, `C:\x\a"b.exe`, `C:\x\a?.exe`,
	}
	for _, in := range bad {
		if _, err := ValidateAppPath(in, inst, win); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}

func TestAppKeysDeterministicAndDistinct(t *testing.T) {
	a, b := AppKeys(curlID), AppKeys(strings.ToUpper(curlID))
	if a != b {
		t.Fatal("keys depend on case")
	}
	seen := map[string]bool{}
	c := AppKeys(appID)
	for _, k := range append(a[:], c[:]...) {
		if seen[k.Key] || len(k.Key) != 36 || k.Key[14] != '5' {
			t.Fatalf("bad/duplicate key %s", k.Key)
		}
		seen[k.Key] = true
	}
	for _, fixed := range []string{SafeV4Key, SafeV6Key, StrictV4Key, StrictV6Key, BootV4Key, BootV6Key, SublayerKey} {
		if seen[fixed] {
			t.Fatal("collides with canary key")
		}
	}
}

func TestScopeWithApps(t *testing.T) {
	j := &Journal{Mode: ModeSafe, AppID: appID, Apps: []AppRule{{Path: `C:\Windows\System32\curl.exe`, AppID: curlID}}}
	fs := append(live(ModeSafe), appFilters(curlID)...)
	if p := ScopeProblems(fs, AllowedIDs(j, appID)...); len(p) != 0 {
		t.Fatal(p)
	}
	// A filter for a program that is not in the journal is out of scope.
	other := appFilters(`\device\harddiskvolume3\x\other.exe`)
	if p := ScopeProblems(append(fs, other[0]), AllowedIDs(j, appID)...); len(p) != 1 {
		t.Fatal(p)
	}
	pr := CompareSpecs(ExpectedFor(j), fs)
	if pr.Expected != 6 || pr.Present != 6 || len(pr.Extra) != 0 {
		t.Fatalf("%+v", pr)
	}
}

func TestJournalWithAppsHashAndCompat(t *testing.T) {
	path := filepath.Join(t.TempDir(), JournalName)
	// A pre-stage-C journal (no apps) keeps its hash.
	old := &Journal{Mode: ModeStrict, AppID: appID}
	old.Save(path)
	if old.Hash != HashFor(ModeStrict, appID) {
		t.Fatal("stage B hash changed")
	}
	j := &Journal{Apps: []AppRule{{Path: `C:\Windows\System32\curl.exe`, AppID: curlID, Applied: time.Now().UTC()}}}
	if err := j.Save(path); err != nil {
		t.Fatal(err)
	}
	if j.Hash == "" {
		t.Fatal("apps-only journal must be hashed")
	}
	j2, err := LoadJournal(path)
	if err != nil || len(j2.Apps) != 1 || !j2.HasApp(strings.ToUpper(curlID)) {
		t.Fatal(j2, err)
	}
	// Tampering with the program list (without a matching hash) is detected.
	tampered := &Journal{Apps: []AppRule{{Path: `C:\x\other.exe`, AppID: `\device\x\other.exe`}}, Hash: j.Hash}
	rawSave(t, path, tampered)
	if _, err := LoadJournal(path); err == nil {
		t.Fatal("tampered program list accepted")
	}
}

func TestOnStartReportsLostApps(t *testing.T) {
	now := time.Now()
	j := &Journal{Running: true, Apps: []AppRule{{Path: `C:\Windows\System32\curl.exe`, AppID: curlID}}}
	a, msg := OnStart(j, nil, now)
	if a != StartReportLost || len(j.Apps) != 0 || !strings.Contains(msg, "curl.exe") || !strings.Contains(msg, "NOT blocked again") || !strings.Contains(msg, "uncleanly") ||
		len(j.LostApps) != 1 || !j.LostUnclean {
		t.Fatal(a, msg)
	}
	// With the Safe canary as well: both are reported.
	j = &Journal{Mode: ModeSafe, AppID: appID, Apps: []AppRule{{Path: `C:\x\a.exe`, AppID: curlID}}}
	_, msg = OnStart(j, nil, now)
	if !strings.Contains(msg, "a.exe") || !strings.Contains(msg, "Safe Recovery canary") || j.Mode != ModeNone {
		t.Fatal(msg)
	}
}

func TestRemoveApp(t *testing.T) {
	j := &Journal{Apps: []AppRule{{AppID: "a"}, {AppID: "b"}}}
	if !j.RemoveApp("A") || j.RemoveApp("a") || len(j.Apps) != 1 || j.Apps[0].AppID != "b" {
		t.Fatal(j.Apps)
	}
}

func rawSave(t *testing.T, path string, j *Journal) {
	t.Helper()
	b, _ := json.Marshal(j)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}
