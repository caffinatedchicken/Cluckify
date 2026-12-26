package i18n

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"testing"
)

// Every key the GUI asks for must exist in both languages. Otherwise the
// window shows the raw key (seen in 0.3.1-rc.4: "svc.lost.again%!(EXTRA …)").
func TestEveryUsedKeyExists(t *testing.T) {
	files, _ := filepath.Glob("../gui/*.go")
	more, _ := filepath.Glob("../../cmd/cluckify/*.go")
	files = append(files, more...)
	if len(files) == 0 {
		t.Skip("gui sources not found")
	}
	re := regexp.MustCompile(`\bT\("([a-zA-Z0-9_.]+)"\)`)
	reKey := regexp.MustCompile(`\bkey\s*:?=\s*"([a-z0-9_]+\.[a-z0-9_.]+)"`) // key := "svc.lost.stop"; T(key)
	used := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range append(re.FindAllSubmatch(b, -1), reKey.FindAllSubmatch(b, -1)...) {
			used[string(m[1])] = true
		}
	}
	var missing []string
	for k := range used {
		for name, tab := range map[string]map[string]string{"en": en, "da": da} {
			if _, ok := tab[k]; !ok {
				missing = append(missing, name+":"+k)
			}
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("%d missing translation(s): %v", len(missing), missing)
	}
}
