package filter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const sample = `# hosts style
0.0.0.0 ads.example.com
127.0.0.1 tracker.example.net # trailing comment
0.0.0.0 localhost
! adblock style
[Adblock Plus]
||metrics.example.org^
||ads.example.com^
@@||allowed.example.com^
||example.com/path^
example.com##.banner
plain-domain.test
*.wild.test
`

func TestParseFormatsAndMatch(t *testing.T) {
	s, st, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if st.Entries != 5 || st.Duplicates != 1 {
		t.Fatalf("stats %+v", st)
	}
	for host, want := range map[string]bool{
		"ads.example.com":      true,
		"x.ads.example.com":    true,
		"example.com":          false,
		"tracker.example.net.": true,
		"METRICS.example.org":  true,
		"a.b.wild.test":        true,
		"plain-domain.test":    true,
		"allowed.example.com":  false,
		"localhost":            false,
		"notads.example.com":   false,
		"1.2.3.4":              false,
		"[2001:db8::1]":        false,
	} {
		if got := s.Match(host); got != want {
			t.Errorf("Match(%q)=%v want %v", host, got, want)
		}
	}
}

func TestRejectsHTMLAndGarbage(t *testing.T) {
	for _, body := range []string{
		"<!DOCTYPE html><html><body>404</body></html>",
		"",
		"# only comments\n! nothing\n",
		strings.Repeat("this is not a domain list at all\n", 50),
	} {
		if _, _, err := Parse(strings.NewReader(body)); err == nil {
			t.Errorf("accepted %q", body[:min(len(body), 30)])
		}
	}
}

func TestStoreVersionsRollbackIntegrity(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir, nil)
	f := filepath.Join(t.TempDir(), "l.txt")
	for i, content := range []string{"one.test\n", "two.test\n", "three.test\n", "four.test\n"} {
		os.WriteFile(f, []byte(content), 0o600)
		v, err := m.ImportFile("mylist", f)
		if err != nil {
			t.Fatal(i, err)
		}
		if len(v.SHA256) != 64 || v.Entries != 1 {
			t.Fatalf("version %+v", v)
		}
	}
	info := m.Info("mylist")
	if len(info.Versions) != KeepVersions {
		t.Fatalf("kept %d versions", len(info.Versions))
	}
	files, _ := filepath.Glob(filepath.Join(dir, "mylist", "v-*.txt"))
	if len(files) != KeepVersions {
		t.Fatalf("files on disk: %d", len(files))
	}
	if !m.Get("mylist").Match("four.test") {
		t.Fatal("current version not active")
	}
	if _, err := m.Rollback("mylist"); err != nil {
		t.Fatal(err)
	}
	if !m.Get("mylist").Match("three.test") || m.Get("mylist").Match("four.test") {
		t.Fatal("rollback did not switch the active set")
	}
	// A fresh manager loads the rolled-back version from disk.
	m2 := NewManager(dir, nil)
	if !m2.Get("mylist").Match("three.test") {
		t.Fatal("rollback not persisted")
	}
	// Tampering is detected.
	cur := m2.Info("mylist").CurrentVersion()
	os.WriteFile(filepath.Join(dir, "mylist", cur.File), []byte("evil.test\n"), 0o600)
	if NewManager(dir, nil).Get("mylist") != nil {
		t.Fatal("tampered list was loaded")
	}
	m.Rollback("mylist")
	if _, err := m.Rollback("mylist"); err == nil {
		t.Fatal("rolled back past the oldest version")
	}
	if err := m.Remove("mylist"); err != nil || m.Get("mylist") != nil {
		t.Fatal("remove failed")
	}
	if _, err := m.ImportFile("../escape", f); err == nil {
		t.Fatal("path traversal id accepted")
	}
}

func TestUpdateHTTPSOnlyAndValidation(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/ok.txt":
			w.Write([]byte("||bad.test^\n||worse.test^\n"))
		case "/html":
			w.Write([]byte("<html><body>rate limited</body></html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	m := NewManager(t.TempDir(), ts.Client())
	if _, err := m.Update(context.Background(), "l", "http://example.test/list.txt"); err == nil {
		t.Fatal("http URL accepted")
	}
	v, err := m.Update(context.Background(), "l", ts.URL+"/ok.txt")
	if err != nil || v.Entries != 2 {
		t.Fatalf("%v %+v", err, v)
	}
	// Same content again: no new version, the rollback history is kept.
	for i := 0; i < 3; i++ {
		again, err := m.Update(context.Background(), "l", ts.URL+"/ok.txt")
		if err != nil || !again.Unchanged || again.Checked.IsZero() {
			t.Fatalf("unchanged update: %v %+v", err, again)
		}
	}
	if n := len(m.Info("l").Versions); n != 1 {
		t.Fatalf("unchanged updates stored %d versions, want 1", n)
	}
	if _, err := m.Update(context.Background(), "l", ts.URL+"/html"); err == nil {
		t.Fatal("HTML page accepted as list")
	}
	if _, err := m.Update(context.Background(), "l", ts.URL+"/missing"); err == nil {
		t.Fatal("404 accepted")
	}
	// Failed updates must not replace the working version.
	if !m.Get("l").Match("bad.test") || len(m.Info("l").Versions) != 1 {
		t.Fatal("failed update changed the active list")
	}
}

func TestCatalogURLsAreHTTPS(t *testing.T) {
	for _, c := range Catalog {
		if !strings.HasPrefix(c.URL, "https://") || c.License == "" || !idRe.MatchString(c.ID) {
			t.Errorf("bad catalog entry %+v", c)
		}
	}
}

func TestManagerReportsWhyAListFailedToLoad(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir, nil)
	// Not downloaded at all.
	if m.Get("nope") != nil || m.LoadError("nope") == nil {
		t.Fatal("missing list must fail with a reason")
	}
	// Corrupted on disk: integrity check must fail, not load silently.
	src := filepath.Join(dir, "src.txt")
	os.WriteFile(src, []byte("a.test\n"), 0o600)
	v, err := m.ImportFile("ads", src)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := m.listDir("ads")
	os.WriteFile(filepath.Join(d, filepath.Base(v.File)), []byte("tampered.test\n"), 0o600)
	m2 := NewManager(dir, nil)
	if m2.Get("ads") != nil {
		t.Fatal("tampered list was loaded")
	}
	if e := m2.LoadError("ads"); e == nil || !strings.Contains(e.Error(), "integrity") {
		t.Fatalf("reason = %v", e)
	}
}
