//go:build windows

package gui

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/caffinatedchicken/Cluckify/internal/canary"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/caffinatedchicken/Cluckify/internal/version"
	"github.com/caffinatedchicken/Cluckify/internal/winapi"
)

// Stage E – proxy enforcement. Binding a program to an endpoint is
// ENFORCEMENT, not routing: the program must itself be set to use that
// proxy; CLUCKIFY only makes sure it can reach nothing else.

const (
	menuBindSafe   = 1000
	menuBindStrict = 2000
)

// pickBinding shows a menu of CLUCKIFY's endpoints under both policies and
// returns the choice. Only loopback endpoints can be chosen.
func (a *App) pickBinding() (endpoint string, strict, ok bool) {
	T := i18n.T
	m, _, _ := pCreatePopupMenu.Call()
	defer pDestroyMenu.Call(m)
	var eps []string
	for i, e := range a.cfg.Endpoints {
		ep, err := canary.ValidateEndpoint(e.Listen)
		label := fmt.Sprintf("%s  (%s)", e.Listen, e.Name)
		flags := uintptr(MF_STRING)
		if err != nil {
			label += " – " + T("bind.notloopback")
			flags |= MF_GRAYED
		}
		eps = append(eps, ep)
		pAppendMenuW.Call(m, flags, uintptr(menuBindSafe+i), u16p(T("bind.safe")+" → "+label))
	}
	if len(eps) == 0 {
		msgBox(a.hwnd, T("bind.noendpoints"), version.Name, MB_ICONINFO)
		return "", false, false
	}
	pAppendMenuW.Call(m, MF_SEPARATOR, 0, 0)
	for i, e := range a.cfg.Endpoints {
		flags := uintptr(MF_STRING)
		if eps[i] == "" {
			flags |= MF_GRAYED
		}
		pAppendMenuW.Call(m, flags, uintptr(menuBindStrict+i), u16p(T("bind.strict")+" → "+fmt.Sprintf("%s  (%s)", e.Listen, e.Name)))
	}
	var pt POINT
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForegroundWindow.Call(a.hwnd)
	r, _, _ := pTrackPopupMenu.Call(m, TPM_RETURNCMD|TPM_RIGHTBUTTON, uintptr(pt.X), uintptr(pt.Y), 0, a.hwnd, 0)
	switch id := int(r); {
	case id >= menuBindStrict && id-menuBindStrict < len(eps):
		return eps[id-menuBindStrict], true, eps[id-menuBindStrict] != ""
	case id >= menuBindSafe && id-menuBindSafe < len(eps):
		return eps[id-menuBindSafe], false, eps[id-menuBindSafe] != ""
	}
	return "", false, false
}

// bindProgram asks for the endpoint and policy, explains what enforcement
// means, and runs the elevated bind.
func (a *App) bindProgram(path string) {
	T := i18n.T
	ep, strict, ok := a.pickBinding()
	if !ok {
		return
	}
	key, args := "bind.confirm.safe", `app bind `+ep+` "`+path+`" --pause`
	if strict {
		key, args = "bind.confirm.strict", `app bind --strict `+ep+` "`+path+`" --pause`
	}
	if msgBox(a.hwnd, fmt.Sprintf(T(key), filepath.Base(path), ep, path), version.Name, MB_YESNO|MB_ICONINFO) != IDYES {
		return
	}
	a.svcElevated(svcproto.ServiceExe, args, "")
	a.svw.next = time.Time{}
}

// svcAppBind binds a program chosen as a file.
func (a *App) svcAppBind() {
	path, ok := fileDialogFilter(a.hwnd, false, i18n.T("bind.pick"), "", "Programs (*.exe)\x00*.exe\x00", "exe")
	if ok {
		a.bindProgram(path)
	}
}

// sysBind binds the program of the selected row in the system monitor.
func (a *App) sysBind() {
	T := i18n.T
	i := selIndex(a.sysList.h)
	if i < 0 || i >= len(a.sys) {
		msgBox(a.hwnd, T("bind.select"), version.Name, MB_ICONINFO)
		return
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(a.sys[i].pid))
	_, path := winapi.ProcessName(pid)
	if pid <= 0 || path == "" {
		msgBox(a.hwnd, T("bind.nopath"), version.Name, MB_ICONINFO)
		return
	}
	a.bindProgram(path)
}

// bindingLines returns critical dashboard lines for bindings whose endpoint
// is not running: the program then has no network access at all – that is
// the intended fail-closed result, but the user must know why.
func (a *App) bindingLines() []string {
	w := &a.svw
	if w.journal == nil {
		return nil
	}
	var out []string
	b := w.journal.Bindings()
	paths := make([]string, 0, len(b))
	for p := range b {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		ep := b[p]
		running := false
		for _, s := range a.statuses {
			if s.Running && strings.EqualFold(strings.TrimSpace(s.Listen), ep) {
				running = true
			}
		}
		if !running {
			out = append(out, fmt.Sprintf(i18n.T("bind.down"), filepath.Base(p), ep))
		}
	}
	return out
}
