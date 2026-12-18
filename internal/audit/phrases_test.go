package audit

import (
	"strings"
	"testing"

	"github.com/caffinatedchicken/Cluckify/internal/canary"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
)

func TestTranslateEventDanish(t *testing.T) {
	old := i18n.Lang()
	i18n.Set("da")
	defer i18n.Set(old)
	w := canary.IdentityWarning("MANTRA.exe", "127.0.0.1:3687", "program file changed since it was bound (SHA-256 aa → bb)")
	got := TranslateEvent(w)
	for _, want := range []string{"Proxylås MANTRA.exe", "programfilen er ændret", "låsen gælder stadig"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	got = TranslateEvent(canary.MarkBindingRemoved(w, `C:\x\MANTRA.exe`))
	if !strings.Contains(got, "låsen er siden fjernet") {
		t.Errorf("removed binding not translated: %q", got)
	}
	if got := TranslateEvent("Strict Lockdown (programs): 2 of 7 filters missing – repaired at 2026-12-18T19:00:00Z"); !strings.Contains(got, "2 af 7 filtre mangler") || !strings.Contains(got, "repareret") {
		t.Errorf("repair not translated: %q", got)
	}
}
