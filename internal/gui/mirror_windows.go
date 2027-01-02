//go:build windows

package gui

import (
	"fmt"
	"strings"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/gateway"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/mirror"
)

const esWantReturn = 0x1000 // Enter makes a new line in a multi-line edit

// mirrorPage holds the controls of the CLUCKMIRROR page (look-alike domains).
type mirrorPage struct {
	title, note, on, blockAll HWND
	protLbl, allowLbl         HWND
	prot, allow               HWND
	save, saved               HWND
	testLbl, testIn, testBtn  HWND
	testOut                   HWND
}

func (a *App) buildMirror() {
	T := i18n.T
	p := &a.mp
	p.title = a.label(T("mirror.title"), roleText)
	p.note = a.label(T("mirror.note"), roleMuted)
	p.on = a.check(T("mirror.on"), nil)
	p.blockAll = a.check(T("mirror.blockall"), nil)
	p.protLbl = a.label(T("mirror.protected"), roleMuted)
	p.allowLbl = a.label(T("mirror.allowed"), roleMuted)
	p.prot = a.edit("", ES_MULTILINE|ES_AUTOVSCROLL|WS_VSCROLL|esWantReturn)
	p.allow = a.edit("", ES_MULTILINE|ES_AUTOVSCROLL|WS_VSCROLL|esWantReturn)
	p.save = a.button(T("btn.apply"), rolePrimary, a.mirrorSave)
	p.saved = a.label("", roleGood)
	p.testLbl = a.label(T("mirror.test"), roleMuted)
	p.testIn = a.edit("", 0)
	p.testBtn = a.button(T("mirror.testbtn"), roleButton, a.mirrorTest)
	p.testOut = a.label("", roleText)
}

func (a *App) layoutMirror(x0, y, cw, ch int) {
	S := a.S
	p := &a.mp
	rowH := S(26)
	move(p.title, x0, y, cw, rowH)
	move(p.note, x0, y+S(28), cw, S(60))
	y += S(94)
	move(p.on, x0, y, cw, rowH)
	move(p.blockAll, x0, y+S(28), cw, rowH)
	y += S(64)
	half := (cw - S(16)) / 2
	boxH := max(ch-(S(94)+S(64))-S(150), S(120))
	move(p.protLbl, x0, y, half, S(40))
	move(p.allowLbl, x0+half+S(16), y, half, S(40))
	y += S(42)
	move(p.prot, x0, y, half, boxH)
	move(p.allow, x0+half+S(16), y, half, boxH)
	y += boxH + S(8)
	move(p.save, x0, y, S(160), S(30))
	move(p.saved, x0+S(170), y+S(4), S(400), rowH)
	y += S(42)
	move(p.testLbl, x0, y+S(4), S(220), rowH)
	move(p.testIn, x0+S(225), y, S(300), rowH)
	move(p.testBtn, x0+S(535), y-S(2), S(140), S(30))
	move(p.testOut, x0, y+S(34), cw, S(40))
}

// refreshMirror shows the saved configuration; an empty protected list shows
// the default list, so the user sees what is checked.
func (a *App) refreshMirror() {
	p := &a.mp
	m := a.cfg.Mirror
	setChecked(p.on, !m.Off)
	setChecked(p.blockAll, m.BlockAll)
	prot := m.Protected
	if len(prot) == 0 {
		prot = mirror.DefaultProtected
	}
	setText(p.prot, strings.Join(prot, "\r\n"))
	setText(p.allow, strings.Join(m.Allowed, "\r\n"))
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r", ""), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func (a *App) mirrorSave() {
	p := &a.mp
	prot := lines(getText(p.prot))
	// Keep "default" as nil, so later improvements to the default list arrive.
	if strings.Join(prot, "\n") == strings.Join(mirror.DefaultProtected, "\n") {
		prot = nil
	}
	a.cfg.Mirror = config.Mirror{Off: !checked(p.on), BlockAll: checked(p.blockAll), Protected: prot, Allowed: lines(getText(p.allow))}
	if a.save() {
		setText(p.saved, i18n.T("saved"))
		a.refreshMirror()
	}
}

// mirrorTest checks one name against the lists as they are in the boxes now
// (saved or not), and says what CLUCKIFY would do.
func (a *App) mirrorTest() {
	p := &a.mp
	host := strings.TrimSpace(getText(p.testIn))
	if host == "" {
		return
	}
	prot := lines(getText(p.prot))
	c := gateway.MirrorChecker(config.Mirror{BlockAll: checked(p.blockAll), Protected: prot, Allowed: lines(getText(p.allow))})
	m, ok := c.Check(host)
	switch {
	case !checked(p.on):
		setText(p.testOut, i18n.T("mirror.test.off"))
	case !ok:
		setText(p.testOut, fmt.Sprintf(i18n.T("mirror.test.ok"), mirror.Normalize(host)))
	case c.Blocks(m):
		setText(p.testOut, fmt.Sprintf(i18n.T("mirror.test.block"), m.Why))
	default:
		setText(p.testOut, fmt.Sprintf(i18n.T("mirror.test.warn"), m.Why))
	}
}
