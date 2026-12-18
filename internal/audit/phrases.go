package audit

import (
	"regexp"
	"strings"

	"github.com/caffinatedchicken/Cluckify/internal/i18n"
)

// The service writes its integrity and recovery events in English (they
// also go to its log). TranslateEvent translates the known fragments for the
// dashboard and self-test (TranslateEvent); unknown parts (Windows error text, paths) stay
// as they are.
var eventPhrasesDA = []struct{ en, da string }{
	{"the binding still applies to this path; bind again to confirm the new file, or unbind", "låsen gælder stadig stien; lås igen for at godkende den nye fil, eller fjern låsen"},
	{"the binding has since been removed", "låsen er siden fjernet"},
	{"program file changed since it was bound", "programfilen er ændret, siden den blev låst"},
	{"program file cannot be read", "programfilen kan ikke læses"},
	{"Proxy binding ", "Proxylås "},
	{" – repair FAILED (the previous filters are unchanged): ", " – reparation FEJLEDE (de tidligere filtre er uændrede): "},
	{" – repair refused: canary app ID changed since it was applied", " – reparation afvist: kanariefuglens app-ID er ændret, siden den blev anvendt"},
	{" – repair refused: ", " – reparation afvist: "},
	{" – repaired at ", " – repareret "},
	{" intact after service start: all ", " intakt efter start af tjenesten: alle "},
	{"filters present and enabled", "filtre til stede og aktive"},
	{"filters missing and", "filtre mangler, og"},
	{"filters missing", "filtre mangler"},
	{"filters DISABLED by Windows", "filtre DEAKTIVERET af Windows"},
	{" DISABLED", " DEAKTIVERET"},
	{"programs", "programmer"},
}

var ofN = regexp.MustCompile(`(\d+) of (\d+) `)

func TranslateEvent(s string) string {
	if i18n.Lang() != "da" {
		return s
	}
	for _, p := range eventPhrasesDA {
		s = strings.ReplaceAll(s, p.en, p.da)
	}
	return ofN.ReplaceAllString(s, "$1 af $2 ")
}
