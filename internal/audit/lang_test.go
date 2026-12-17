package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"

	"github.com/caffinatedchicken/Cluckify/internal/i18n"
)

// TestEveryAuditStringHasDanish parses audit.go and checks that every string
// literal handed to the result helpers has a Danish translation with the same
// format verbs.
func TestEveryAuditStringHasDanish(t *testing.T) {
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, "audit.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	helpers := map[string]bool{"add": true, "verdict": true, "tr": true, "result": true, "probe": true}
	n := 0
	ast.Inspect(f, func(x ast.Node) bool {
		c, ok := x.(*ast.CallExpr)
		if !ok {
			return true
		}
		id, ok := c.Fun.(*ast.Ident)
		if !ok || !helpers[id.Name] {
			return true
		}
		for _, a := range c.Args {
			b, ok := a.(*ast.BasicLit)
			if !ok || b.Kind != token.STRING {
				continue
			}
			s, _ := strconv.Unquote(b.Value)
			if s == "" || s == "—" || strings.HasPrefix(s, "audit.") {
				continue
			}
			n++
			d, ok := da[s]
			if !ok {
				t.Errorf("no Danish text for %q", s)
				continue
			}
			if verbs(s) != verbs(d) {
				t.Errorf("format verbs differ: %q vs %q", s, d)
			}
		}
		return true
	})
	if n < 60 {
		t.Fatalf("only %d strings found – parser check broken?", n)
	}
}

func verbs(s string) string {
	var b strings.Builder
	for i := 0; i < len(s)-1; i++ {
		if s[i] == '%' {
			b.WriteByte(s[i+1])
			i++
		}
	}
	return b.String()
}

func TestTranslationIsUsed(t *testing.T) {
	i18n.Set("da")
	defer i18n.Set("en")
	r := result("x", "kill switch (simulated drop)", Simulated, "armed – %s is up", "wg0")
	if r.Check != "kill switch (simuleret udfald)" || r.Detail != "aktiv – wg0 er oppe" || r.Key != "kill switch (simulated drop)" {
		t.Fatalf("%+v", r)
	}
}
