package appblock

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBlockedFollowsJournal(t *testing.T) {
	p := filepath.Join(t.TempDir(), JournalName)
	clock := time.Now()
	l := New(p)
	l.now = func() time.Time { return clock }
	if l.Blocked(`C:\Windows\System32\curl.exe`) {
		t.Fatal("missing journal blocks")
	}
	os.WriteFile(p, []byte(`{"mode":"","apps":[{"path":"C:\\Windows\\System32\\curl.exe","appId":"x"}]}`), 0o600)
	clock = clock.Add(2 * time.Second)
	if !l.Blocked(`c:\windows\system32\CURL.EXE`) || l.Blocked(`C:\x\other.exe`) || l.Count() != 1 {
		t.Fatal("block not seen")
	}
	if ps := l.Paths(); len(ps) != 1 || ps[0] != `C:\Windows\System32\curl.exe` {
		t.Fatalf("paths %v", ps)
	}
	// Unblocked (journal rewritten): allowed again after the next check.
	os.WriteFile(p, []byte(`{"mode":""}`), 0o600)
	os.Chtimes(p, clock.Add(time.Minute), clock.Add(time.Minute))
	clock = clock.Add(2 * time.Second)
	if l.Blocked(`C:\Windows\System32\curl.exe`) {
		t.Fatal("unblock not seen")
	}
	// A corrupt journal keeps the last known list (never silently drops a block).
	os.WriteFile(p, []byte(`{"apps":[{"path":"C:\\a.exe"}]}`), 0o600)
	os.Chtimes(p, clock.Add(2*time.Minute), clock.Add(2*time.Minute))
	clock = clock.Add(2 * time.Second)
	l.Blocked("x")
	os.WriteFile(p, []byte(`{garbage`), 0o600)
	os.Chtimes(p, clock.Add(3*time.Minute), clock.Add(3*time.Minute))
	clock = clock.Add(2 * time.Second)
	if !l.Blocked(`C:\a.exe`) {
		t.Fatal("corrupt journal dropped the block")
	}
	if (*List)(nil).Blocked(`C:\a.exe`) || New("").Blocked(`C:\a.exe`) {
		t.Fatal("nil/empty list blocks")
	}
}

func TestStrictFollowsJournal(t *testing.T) {
	p := filepath.Join(t.TempDir(), JournalName)
	clock := time.Now()
	l := New(p)
	l.now = func() time.Time { return clock }
	os.WriteFile(p, []byte(`{"appMode":"strict","apps":[{"path":"C:\\Windows\\System32\\curl.exe","appId":"x"}]}`), 0o600)
	if !l.Strict() || !l.Blocked(`C:\Windows\System32\curl.exe`) {
		t.Fatal("strict block not seen")
	}
	os.WriteFile(p, []byte(`{"apps":[{"path":"C:\\Windows\\System32\\curl.exe","appId":"x"}]}`), 0o600)
	os.Chtimes(p, clock.Add(time.Minute), clock.Add(time.Minute))
	clock = clock.Add(2 * time.Second)
	if l.Strict() {
		t.Fatal("safe block reported as strict")
	}
}

func TestBindingsAreNotBlocks(t *testing.T) {
	p := filepath.Join(t.TempDir(), JournalName)
	l := New(p)
	os.WriteFile(p, []byte(`{"apps":[{"path":"C:\\FF\\firefox.exe","kind":"proxy","endpoint":"127.0.0.1:3686"},{"path":"C:\\Windows\\System32\\curl.exe"}]}`), 0o600)
	if l.Blocked(`C:\FF\firefox.exe`) {
		t.Fatal("a bound program must not be refused as blocked")
	}
	if got := l.BoundTo(`c:\ff\FIREFOX.exe`); got != "127.0.0.1:3686" {
		t.Fatalf("bound to %q", got)
	}
	if !l.Blocked(`C:\Windows\System32\curl.exe`) || l.BoundTo(`C:\Windows\System32\curl.exe`) != "" {
		t.Fatal("block mixed up with binding")
	}
	if ps := l.Paths(); len(ps) != 2 {
		t.Fatalf("paths %v", ps)
	}
}
