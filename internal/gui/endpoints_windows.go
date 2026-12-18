//go:build windows

package gui

import (
	"fmt"
	"strings"

	"github.com/caffinatedchicken/Cluckify/internal/gateway"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/notify"
	"github.com/caffinatedchicken/Cluckify/internal/version"
)

// endpointPage holds the controls of the "Endpoints" page.
type endpointPage struct {
	note                      HWND
	list                      *vlist
	lblName, lblAddr, lblProf HWND
	name, addr, prof          HWND
	btnSave                   HWND
	btns                      []HWND
	hint                      HWND
	selected                  string // endpoint id
	profNames                 []string
}

func (a *App) buildEndpoints() {
	T := i18n.T
	p := &a.ep
	p.note = a.label(T("ep.note"), roleMuted)
	p.list = a.list([]colDef{{"col.name", 130}, {"col.addr", 135}, {"col.profile", 125}, {"col.status", 150},
		{"col.route", 170}, {"col.dns", 170}, {"col.security", 260}, {"col.active", 55}, {"col.allowed", 65}, {"col.blockedN", 70},
		{"col.failedN", 60}, {"col.up", 75}, {"col.down", 80}},
		a.epCell, a.epColor, func(r int) string {
			if r < len(a.statuses) {
				return a.statuses[r].ID
			}
			return ""
		})
	p.list.onSelect = a.epSelected
	p.lblName = a.label(T("ep.name"), roleMuted)
	p.lblAddr = a.label(T("ep.addr"), roleMuted)
	p.lblProf = a.label(T("ep.profile"), roleMuted)
	p.name = a.edit("", 0)
	p.addr = a.edit("", 0)
	p.prof = a.combo(nil, -1, nil)
	p.btnSave = a.button(T("ep.save"), rolePrimary, a.epSave)
	p.btns = []HWND{
		a.button(T("ep.add"), roleButton, a.epAdd),
		a.button(T("ep.clone"), roleButton, a.epClone),
		a.button(T("ep.toggle"), roleButton, a.epToggle),
		a.button(T("ep.delete"), roleDanger, a.epDelete),
		a.button(T("ep.editprofile"), roleButton, a.epEditProfile),
		a.button(T("ep.copy"), roleButton, a.epCopy),
	}
	p.hint = a.label("", roleMuted)
}

func (a *App) layoutEndpoints(x0, y, cw, ch int) {
	S := a.S
	p := &a.ep
	rowH := S(26)
	move(p.note, x0, y, cw, S(40))
	formH := S(150)
	lh := ch - S(48) - formH
	move(p.list.h, x0, y+S(48), cw, lh)
	fy := y + S(48) + lh + S(12)
	move(p.lblName, x0, fy, S(200), S(20))
	move(p.name, x0, fy+S(22), S(200), rowH)
	move(p.lblAddr, x0+S(212), fy, S(180), S(20))
	move(p.addr, x0+S(212), fy+S(22), S(180), rowH)
	move(p.lblProf, x0+S(404), fy, S(220), S(20))
	move(p.prof, x0+S(404), fy+S(22), S(220), S(260))
	move(p.btnSave, x0+S(636), fy+S(20), S(150), S(30))
	bx := x0
	for _, b := range p.btns {
		move(b, bx, fy+S(64), S(148), S(32))
		bx += S(156)
	}
	move(p.hint, x0, fy+S(106), cw, S(40))
}

// refreshEndpoints reloads statuses; with reload it also refills the form.
func (a *App) refreshEndpoints(reload bool) {
	a.update(a.ep.list, func() int {
		a.statuses = a.d.Gateway.Statuses()
		return len(a.statuses)
	})
	if reload {
		a.ep.profNames = a.ep.profNames[:0]
		for _, pr := range a.cfg.Profiles {
			a.ep.profNames = append(a.ep.profNames, pr.Name)
		}
		if a.ep.selected == "" && len(a.cfg.Endpoints) > 0 {
			a.ep.selected = a.cfg.Endpoints[0].ID
		}
		a.epLoadForm()
		for i, st := range a.statuses {
			if st.ID == a.ep.selected {
				setSel(a.ep.list.h, i)
			}
		}
	}
}

func (a *App) epSelected(row int) {
	if row < 0 || row >= len(a.statuses) {
		return
	}
	a.ep.selected = a.statuses[row].ID
	a.epLoadForm()
}

func (a *App) epLoadForm() {
	e := a.cfg.Endpoint(a.ep.selected)
	sel := -1
	name, addr := "", ""
	if e != nil {
		name, addr = e.Name, e.Listen
		for i, n := range a.ep.profNames {
			if n == e.Profile {
				sel = i
			}
		}
	}
	setText(a.ep.name, name)
	setText(a.ep.addr, addr)
	comboSet(a.ep.prof, a.ep.profNames, sel)
	if e != nil {
		setText(a.ep.hint, fmt.Sprintf(i18n.T("ep.hint"), e.Listen, e.Listen, e.Listen))
	} else {
		setText(a.ep.hint, "")
	}
}

func (a *App) epCell(r, c int) string {
	if r >= len(a.statuses) {
		return ""
	}
	T := i18n.T
	x := a.statuses[r]
	switch c {
	case 0:
		return x.Name
	case 1:
		return x.Listen
	case 2:
		return x.Profile
	case 3:
		switch {
		case x.Err != "":
			return T("ep.st.error") + ": " + x.Err
		case !x.Enabled:
			return T("ep.st.disabled")
		case x.Running:
			return "● " + T("ep.st.running")
		}
		return T("ep.st.stopped")
	case 4:
		return x.Route
	case 5:
		return x.DNS
	case 6:
		return securityText(x)
	case 7:
		return fmt.Sprint(x.Stats.Active)
	case 8:
		return fmt.Sprint(x.Stats.Allowed)
	case 9:
		return fmt.Sprint(x.Stats.Blocked)
	case 10:
		return fmt.Sprint(x.Stats.Failed)
	case 11:
		return humanBytes(x.Stats.Up)
	case 12:
		return humanBytes(x.Stats.Down)
	}
	return ""
}

// securityText summarises the endpoint's enforced protections. It only lists
// what the proxy actually enforces for this endpoint.
func securityText(x gateway.Status) string {
	T := i18n.T
	var parts []string
	switch {
	case x.KillSwitch && x.Tripped:
		parts = append(parts, T("sec.ks.tripped"))
	case x.KillSwitch:
		parts = append(parts, T("sec.ks.armed"))
	}
	if x.DenyDirect {
		parts = append(parts, T("sec.nodirect"))
	}
	if x.GuardPorts != "" {
		parts = append(parts, fmt.Sprintf(T("sec.ports"), x.GuardPorts))
	}
	if x.GuardLAN {
		parts = append(parts, T("sec.nolan"))
	}
	if x.EncryptedDNS {
		parts = append(parts, T("sec.encdns"))
	}
	if x.ListsActive > 0 {
		parts = append(parts, fmt.Sprintf(T("sec.lists"), x.ListsActive))
	}
	if x.ListsMissing > 0 {
		parts = append(parts, fmt.Sprintf(T("sec.listsmissing"), x.ListsMissing))
	}
	if x.DefaultDeny {
		parts = append(parts, T("sec.allowlist"))
	}
	if len(parts) == 0 {
		return T("sec.basic")
	}
	return strings.Join(parts, " · ")
}

func (a *App) epColor(r int) (COLORREF, bool) {
	if r >= len(a.statuses) {
		return 0, false
	}
	x := a.statuses[r]
	switch {
	case x.Err != "" || x.Tripped:
		return a.pal.bad, true
	case !x.Enabled || !x.Running:
		return a.pal.muted, true
	}
	return a.pal.good, true
}

func (a *App) epSelectedOrWarn() string {
	if a.cfg.Endpoint(a.ep.selected) == nil {
		msgBox(a.hwnd, i18n.T("select.first"), version.Name, MB_ICONINFO)
		return ""
	}
	return a.ep.selected
}

func (a *App) epAdd() {
	e := a.cfg.AddEndpoint(i18n.T("ep.newname"))
	a.ep.selected = e.ID
	if a.save() {
		a.refreshEndpoints(true)
	}
}

func (a *App) epClone() {
	id := a.epSelectedOrWarn()
	if id == "" {
		return
	}
	e, err := a.cfg.CloneEndpoint(id)
	if err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		return
	}
	a.ep.selected = e.ID
	if a.save() {
		a.refreshEndpoints(true)
	}
}

func (a *App) epSave() {
	id := a.epSelectedOrWarn()
	if id == "" {
		return
	}
	e := a.cfg.Endpoint(id)
	e.Name = strings.TrimSpace(getText(a.ep.name))
	e.Listen = strings.TrimSpace(getText(a.ep.addr))
	if i := comboSel(a.ep.prof); i >= 0 && i < len(a.ep.profNames) {
		e.Profile = a.ep.profNames[i]
	}
	if a.save() {
		a.refreshEndpoints(true)
	} else {
		a.refreshEndpoints(true) // config was reset to the stored version
	}
}

func (a *App) epToggle() {
	id := a.epSelectedOrWarn()
	if id == "" {
		return
	}
	e := a.cfg.Endpoint(id)
	e.Enabled = !e.Enabled
	if a.save() {
		a.refreshEndpoints(true)
	}
}

func (a *App) epDelete() {
	id := a.epSelectedOrWarn()
	if id == "" {
		return
	}
	e := a.cfg.Endpoint(id)
	if msgBox(a.hwnd, fmt.Sprintf(i18n.T("ep.confirmdelete"), e.Name, e.Listen), version.Name, MB_YESNO|MB_ICONWARNING) != IDYES {
		return
	}
	a.cfg.DeleteEndpoint(id)
	a.ep.selected = ""
	if a.save() {
		a.refreshEndpoints(true)
	}
}

func (a *App) epEditProfile() {
	id := a.epSelectedOrWarn()
	if id == "" {
		return
	}
	a.cfg.ActiveProfile = a.cfg.Endpoint(id).Profile
	if a.save() {
		a.showPage(pgProxy)
	}
}

func (a *App) epCopy() {
	id := a.epSelectedOrWarn()
	if id == "" {
		return
	}
	addr := a.cfg.Endpoint(id).Listen
	if copyToClipboard(a.hwnd, addr) {
		a.notify(notify.Info, "copied", i18n.T("copied"), addr, false)
	}
}
