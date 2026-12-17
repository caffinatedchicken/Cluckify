package monitor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLifecycleAndLogPrivacy(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "connections-2000-01-01.jsonl")
	os.WriteFile(old, []byte("{}\n"), 0o600)

	m := New(2)
	m.SetLogging(LogOptions{Enabled: true, Dir: dir, RetentionDays: 7, OmitHosts: true})
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("old log not pruned")
	}
	for i := 0; i < 3; i++ {
		c := m.Begin(&Conn{Host: "secret.example", Port: 443, Protocol: "SOCKS5"})
		c.Up.Add(10)
		m.Finish(c, StatusBlocked, "rule: block secret.example")
	}
	if len(m.List()) != 2 {
		t.Fatal("history not capped")
	}
	st := m.Stats()
	if st.Blocked != 3 || st.Up != 30 {
		t.Fatalf("stats %+v", st)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "connections-*.jsonl"))
	if len(files) != 1 {
		t.Fatalf("files %v", files)
	}
	b, _ := os.ReadFile(files[0])
	if strings.Contains(string(b), "secret.example") {
		t.Fatalf("host leaked into privacy log: %s", b)
	}
	if got := SearchLogs(dir, "blocked", 10); len(got) != 3 {
		t.Fatalf("search got %d", len(got))
	}
}

func TestCloseAll(t *testing.T) {
	m := New(10)
	closed := 0
	for i := 0; i < 3; i++ {
		c := m.Begin(&Conn{Start: time.Now()})
		m.SetCloser(c, func() { closed++ })
	}
	if n := m.CloseAll("x"); n != 3 || closed != 3 {
		t.Fatalf("closed %d/%d", n, closed)
	}
}
