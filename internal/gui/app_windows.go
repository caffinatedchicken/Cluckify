//go:build windows

// Package gui is CLUCKIFY's native Win32 desktop interface.
package gui

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/dns"
	"github.com/caffinatedchicken/Cluckify/internal/filter"
	"github.com/caffinatedchicken/Cluckify/internal/gateway"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/netinfo"
	"github.com/caffinatedchicken/Cluckify/internal/notify"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/caffinatedchicken/Cluckify/internal/update"
	"github.com/caffinatedchicken/Cluckify/internal/version"
	"github.com/caffinatedchicken/Cluckify/internal/winapi"
)

// Deps are the backend components the UI drives.
type Deps struct {
	Store   *config.Store
	Gateway *gateway.Gateway
	Lists   *filter.Manager
	Mon     *monitor.Monitor
	LogDir  string
	LoadErr error
}

const (
	className = "CluckifyMainWindow"
	trayMsg   = WM_APP + 1
	timerID   = 1
)

const (
	pgDash = iota
	pgEndpoints
	pgConn
	pgSys
	pgAudit
	pgRules
	pgProtect
	pgMirror
	pgLearn
	pgService
	pgLists
	pgProxy
	pgNet
	pgLogs
	pgCluck
	pgAbout
	numPages
)

type palette struct {
	bg, panel, text, muted, accent, good, bad, edit, button, buttonHot, selection COLORREF
}

var darkPalette = palette{
	bg: rgb(0x1e, 0x1f, 0x22), panel: rgb(0x2b, 0x2d, 0x31), text: rgb(0xe8, 0xe8, 0xea),
	muted: rgb(0xa0, 0xa3, 0xa8), accent: rgb(0xf2, 0xa3, 0x1b), good: rgb(0x43, 0xd0, 0x75),
	bad: rgb(0xf2, 0x55, 0x55), edit: rgb(0x31, 0x33, 0x38), button: rgb(0x3a, 0x3d, 0x43),
	buttonHot: rgb(0x4a, 0x4d, 0x55), selection: rgb(0x40, 0x42, 0x48),
}

var lightPalette = palette{
	bg: rgb(0xf6, 0xf6, 0xf8), panel: rgb(0xe6, 0xe7, 0xeb), text: rgb(0x1a, 0x1a, 0x1e),
	muted: rgb(0x5a, 0x5d, 0x63), accent: rgb(0xc7, 0x7a, 0x00), good: rgb(0x1a, 0x8f, 0x3c),
	bad: rgb(0xc6, 0x28, 0x28), edit: rgb(0xff, 0xff, 0xff), button: rgb(0xd9, 0xdb, 0xe0),
	buttonHot: rgb(0xc8, 0xcb, 0xd2), selection: rgb(0xd0, 0xd4, 0xdc),
}

type role int

const (
	roleText role = iota
	roleMuted
	roleAccent
	roleGood
	roleBad
	roleTitle
	roleNav
	rolePrimary
	roleButton
	roleDanger
	roleSidebar
)

type colDef struct {
	key   string
	width int
}

type vlist struct {
	h        HWND
	n        int
	cell     func(r, c int) string
	color    func(r int) (COLORREF, bool)
	key      func(r int) string
	onSelect func(r int)
}

// App is the main window and all its state. All methods run on the UI thread.
type App struct {
	d     Deps
	cfg   *config.Config
	hinst HANDLE
	hwnd  HWND
	dpi   int
	pal   palette
	dark  bool

	brBg, brPanel, brEdit              HBRUSH
	font, fontBold, fontTitle, fontBig HFONT
	fontMono                           HFONT
	iconBig, iconSmall                 HICON

	nextID   uintptr
	handlers map[uintptr]func(code uint32)
	roles    map[HWND]role
	edits    map[HWND]bool
	lists    map[HWND]*vlist
	combos   []HWND
	all      []HWND

	building int
	pages    [numPages][]HWND
	page     int
	nav      [numPages]HWND
	sidebar  []HWND

	// header
	hdrProxy, hdrKS, hdrRoute HWND
	btnToggle                 HWND

	// dashboard
	dashTitle, dashNote HWND
	dashAlert           HWND // unresolved critical warnings (kill switch, closed endpoints, service)
	dashAck             HWND // acknowledge the service's loss / integrity warnings
	dashRestore         HWND // put remembered locks back after a service reinstall
	dashForget          HWND // forget them
	restoreShown        bool
	alertRows           int // text rows the alert needs (layout)
	ackShown            bool
	ksSeen              map[string]bool // endpoint ID → tripped, for one notification per change
	trayTip             string
	loading             chan struct{}     // closed when blocklists are loaded at start-up
	errSeen             map[string]string // endpoint ID → error already announced
	svw                 svcWatch          // service watchdog (stage C program blocks)
	startAfterLoad      bool              // start/stop pressed while loading (toggles the start-up wish)
	dashKeys, dashVals  []HWND
	dashRoutesT         HWND // "Where does the traffic go?"
	dashRoutes          HWND // one line per running port
	lastRoutes          string
	dashStart, dashCopy HWND
	dashUpdate          HWND // "Check for update" / "Update available: …"
	updBusy             bool
	updAvail            update.Release

	// connections
	connSearchLbl, connSearch, connFilter HWND
	connList                              *vlist
	connBtns                              []HWND
	conns                                 []monitor.Snapshot

	// system
	sysNote, sysSearch, sysUDP, sysAuto, sysRefresh HWND
	sysList                                         *vlist
	sys                                             []sysRow
	sysBindBtn                                      HWND
	bindSeen                                        map[string]bool
	bypassCount                                     int

	// rules
	rulesNote, rulesDefLbl, rulesDef                                      HWND
	rulesList                                                             *vlist
	ruleLbls                                                              []HWND
	ruleAction, ruleHost, rulePorts, ruleApp, ruleNoteE, ruleDur, ruleAdd HWND
	ruleBtns                                                              []HWND

	// proxy & profiles
	pxLbls                                                        []HWND
	pxProfile, pxName, pxNew, pxDel                               HWND
	pxUpType, pxUpAddr, pxUser, pxPass, pxBind, pxKS, pxKSAdapter HWND
	pxDNS, pxLAN, pxLog, pxRet, pxOmit, pxTray, pxAuto            HWND
	pxUpdate                                                      HWND // check for updates at start
	pxNotifyLbl, pxWinStart                                       HWND
	pxNCat                                                        [4]HWND // info, blocked, security, critical
	pxTheme, pxLang, pxApply, pxSaved                             HWND
	pxImport, pxExport                                            HWND
	bindNames, ksNames                                            []string

	// network
	netNote, netRefresh HWND
	netList             *vlist
	adapters            []netinfo.Adapter

	// logs
	logNote, logSearch, logGo, logOpen, logOut HWND
	cluck                                      cluckPage

	// about
	aboutText, aboutVer, aboutLink, aboutCfg HWND
	aboutExport, aboutImport                 HWND

	ep                                                        endpointPage
	lp                                                        listsPage
	au                                                        auditPage
	pp                                                        protectPage
	mp                                                        mirrorPage
	lp2                                                       learnPage
	sv                                                        servicePage
	statuses                                                  []gateway.Status
	rulesProfLbl, rulesProf                                   HWND
	pxDup, pxDirect, pxLogModeLbl, pxLogMode                  HWND
	pxDnsLbl, pxDnsMode, pxDnsURLLbl, pxDnsURL, pxDnsFallback HWND
	pxGuardHdr, pxPortsLbl, pxPorts, pxBlockLAN, pxGuardNote  HWND
	pxTplNormal, pxTplStrict                                  HWND
	pxLearn, pxTplLearning, pxTplLockdown                     HWND
	tplPolicy                                                 rules.Action // set by a template, saved on Apply

	tray         NOTIFYICONDATAW
	taskbarMsg   uint32
	trayHintDone bool
	ticks        int
	notes        *notify.Grouper // pop-up categories, grouping and pacing
	lastEvent    string
	quitting     bool
	ready        bool
}

var theApp *App

// Run creates the main window and runs the message loop until exit.
func Run(d Deps) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Single instance: bring the existing window forward instead.
	_, _, err := pCreateMutexW.Call(0, 0, u16p("Local\\CluckifySingleInstance"))
	if errno, ok := err.(syscall.Errno); ok && errno == ERROR_ALREADY_EXISTS {
		if h, _, _ := pFindWindowW.Call(u16p(className), 0); h != 0 {
			pShowWindow.Call(h, SW_RESTORE)
			pSetForegroundWindow.Call(h)
		}
		return nil
	}

	a := &App{d: d, handlers: map[uintptr]func(uint32){}, roles: map[HWND]role{}, edits: map[HWND]bool{}, lists: map[HWND]*vlist{}, nextID: 1000}
	theApp = a
	a.cfg = d.Store.Get()
	a.setLanguage()

	icc := INITCOMMONCONTROLSEX{DwICC: 0x1 | 0x4 | 0x100} // listview, bar, standard classes
	icc.DwSize = uint32(unsafe.Sizeof(icc))
	pInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))
	if b := winBuild(); b >= 18362 {
		// Opt in to dark scrollbars/menus for dark-themed controls (uxtheme #135).
		if uxtheme.Load() == nil {
			gpa := kernel32.NewProc("GetProcAddress")
			if p, _, _ := gpa.Call(uxtheme.Handle(), 135); p != 0 {
				syscall.SyscallN(p, 1) // SetPreferredAppMode(AllowDark)
			}
		}
	}

	a.hinst, _, _ = pGetModuleHandleW.Call(0)
	hdc, _, _ := pGetDC.Call(0)
	dpi, _, _ := pGetDeviceCaps.Call(hdc, 88)
	pReleaseDC.Call(0, hdc)
	a.dpi = int(dpi)
	if a.dpi < 96 {
		a.dpi = 96
	}
	a.iconBig, _, _ = pLoadImageW.Call(a.hinst, 1, IMAGE_ICON, uintptr(a.S(32)), uintptr(a.S(32)), 0)
	a.iconSmall, _, _ = pLoadImageW.Call(a.hinst, 1, IMAGE_ICON, uintptr(a.S(16)), uintptr(a.S(16)), 0)
	cursor, _, _ := pLoadCursorW.Call(0, IDC_ARROW)

	wc := WNDCLASSEXW{
		LpfnWndProc:   syscall.NewCallback(wndProc),
		HInstance:     a.hinst,
		HIcon:         a.iconBig,
		HIconSm:       a.iconSmall,
		HCursor:       cursor,
		LpszClassName: u16(className),
	}
	wc.CbSize = uint32(unsafe.Sizeof(wc))
	if r, _, e := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("RegisterClassEx: %v", e)
	}
	r, _, _ := pRegisterWindowMessageW.Call(u16p("TaskbarCreated"))
	a.taskbarMsg = uint32(r)

	h, _, e := pCreateWindowExW.Call(WS_EX_CONTROLPARENT, u16p(className), u16p(version.Name),
		WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN, 0x80000000, 0x80000000, uintptr(a.S(1180)), uintptr(a.S(760)), 0, 0, a.hinst, 0)
	if h == 0 {
		return fmt.Errorf("CreateWindowEx: %v", e)
	}
	a.hwnd = h
	a.build()
	a.applyTheme()
	a.addTray()
	a.ready = true
	a.showPage(pgDash)
	a.layout()
	if !winapi.StartedInTray() {
		pShowWindow.Call(h, SW_SHOW)
		pUpdateWindow.Call(h)
	} // started with Windows: stay in the notification area (tray icon)

	if d.LoadErr != nil {
		msgBox(h, d.LoadErr.Error(), version.Name, MB_ICONWARNING)
	}
	a.startLoading()
	if a.cfg.UI.CheckUpdates {
		a.checkUpdate(false) // the user's choice; silent unless a newer release exists
	}
	a.tick()
	pSetTimer.Call(h, timerID, 1000, 0)

	var m MSG
	for {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		if isDlg, _, _ := pIsDialogMessageW.Call(a.hwnd, uintptr(unsafe.Pointer(&m))); isDlg != 0 {
			continue
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func (a *App) setLanguage() {
	l := a.cfg.UI.Language
	if l == "" {
		id, _, _ := pGetUserDefaultUILanguage.Call()
		if id&0x3FF == 0x06 {
			l = "da"
		}
	}
	i18n.Set(l)
}

// S scales a 96-DPI value to the screen DPI.
func (a *App) S(v int) int { return v * a.dpi / 96 }

// ---------------------------------------------------------------- controls

func (a *App) id() uintptr { a.nextID++; return a.nextID }

func (a *App) create(class, text string, style, exStyle uint32, fn func(uint32)) HWND {
	id := a.id()
	h, _, _ := pCreateWindowExW.Call(uintptr(exStyle), u16p(class), u16p(text),
		uintptr(WS_CHILD|style), 0, 0, 10, 10, a.hwnd, id, a.hinst, 0)
	if fn != nil {
		a.handlers[id] = fn
	}
	send(h, WM_SETFONT, a.font, 1)
	a.all = append(a.all, h)
	if a.building >= 0 {
		a.pages[a.building] = append(a.pages[a.building], h)
	}
	return h
}

func (a *App) label(text string, r role) HWND {
	h := a.create("STATIC", text, SS_LEFT|SS_NOPREFIX, 0, nil)
	a.roles[h] = r
	switch r {
	case roleTitle:
		send(h, WM_SETFONT, a.fontTitle, 1)
	case roleAccent, roleGood, roleBad:
		send(h, WM_SETFONT, a.fontBold, 1)
	}
	return h
}

func (a *App) edit(text string, style uint32) HWND {
	h := a.create("EDIT", text, WS_TABSTOP|WS_BORDER|ES_AUTOHSCROLL|style, 0, nil)
	send(h, EM_SETLIMITTEXT, 4096, 0)
	a.edits[h] = true
	return h
}

func (a *App) editCB(text string, style uint32, fn func()) HWND {
	h := a.edit(text, style)
	// Edit controls report EN_CHANGE through WM_COMMAND with their id,
	// which is the id create() just assigned.
	idOf := a.nextID
	a.handlers[idOf] = func(code uint32) {
		if code == EN_CHANGE {
			fn()
		}
	}
	return h
}

func (a *App) button(text string, r role, fn func()) HWND {
	h := a.create("BUTTON", text, WS_TABSTOP|BS_OWNERDRAW, 0, func(code uint32) {
		if code == BN_CLICKED {
			fn()
		}
	})
	a.roles[h] = r
	if r == roleNav {
		send(h, WM_SETFONT, a.fontBig, 1)
	}
	return h
}

func (a *App) check(text string, fn func()) HWND {
	h := a.create("BUTTON", text, WS_TABSTOP|BS_AUTOCHECKBOX, 0, func(code uint32) {
		if code == BN_CLICKED && fn != nil {
			fn()
		}
	})
	sp := u16(" ")
	pSetWindowTheme.Call(h, uintptr(unsafe.Pointer(sp)), uintptr(unsafe.Pointer(sp)))
	a.roles[h] = roleText
	return h
}

func (a *App) combo(items []string, sel int, fn func()) HWND {
	h := a.create("COMBOBOX", "", WS_TABSTOP|WS_VSCROLL|CBS_DROPDOWNLIST, 0, func(code uint32) {
		if code == CBN_SELCHANGE && fn != nil {
			fn()
		}
	})
	comboSet(h, items, sel)
	a.combos = append(a.combos, h)
	return h
}

func (a *App) list(cols []colDef, cell func(r, c int) string, color func(int) (COLORREF, bool), key func(int) string) *vlist {
	h := a.create("SysListView32", "", WS_TABSTOP|WS_BORDER|LVS_REPORT|LVS_SINGLESEL|LVS_SHOWSELALWAYS|LVS_OWNERDATA, 0, nil)
	send(h, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER)
	for i, c := range cols {
		col := LVCOLUMNW{Mask: LVCF_TEXT | LVCF_WIDTH, Cx: int32(a.S(c.width)), PszText: u16(i18n.T(c.key))}
		send(h, LVM_INSERTCOLUMNW, uintptr(i), uintptr(unsafe.Pointer(&col)))
	}
	v := &vlist{h: h, cell: cell, color: color, key: key}
	a.lists[h] = v
	return v
}

func selIndex(lv HWND) int { return int(int32(send(lv, LVM_GETNEXTITEM, ^uintptr(0), LVNI_SELECTED))) }

func setSel(lv HWND, idx int) {
	clear := LVITEMW{StateMask: LVIS_SELECTED | LVIS_FOCUSED}
	send(lv, LVM_SETITEMSTATE, ^uintptr(0), uintptr(unsafe.Pointer(&clear)))
	if idx >= 0 {
		it := LVITEMW{StateMask: LVIS_SELECTED | LVIS_FOCUSED, State: LVIS_SELECTED | LVIS_FOCUSED}
		send(lv, LVM_SETITEMSTATE, uintptr(idx), uintptr(unsafe.Pointer(&it)))
	}
}

// update swaps the list's data (via swap) while keeping the selected row.
func (a *App) update(v *vlist, swap func() int) {
	key := ""
	old := selIndex(v.h)
	if old >= 0 && old < v.n && v.key != nil {
		key = v.key(old)
	}
	v.n = swap()
	send(v.h, LVM_SETITEMCOUNT, uintptr(v.n), LVSICF_NOSCROLL)
	if key != "" {
		idx := -1
		for i := 0; i < v.n; i++ {
			if v.key(i) == key {
				idx = i
				break
			}
		}
		if idx != old {
			setSel(v.h, idx)
		}
	} else if old >= v.n {
		setSel(v.h, -1)
	}
	pInvalidateRect.Call(v.h, 0, 0)
}

// ---------------------------------------------------------------- build

func (a *App) build() {
	T := i18n.T
	a.fonts()

	a.building = -1
	a.sidebar = append(a.sidebar, a.label("CLUCKIFY", roleSidebar))
	send(a.sidebar[0], WM_SETFONT, a.fontTitle, 1)
	navKeys := []string{"nav.dashboard", "nav.endpoints", "nav.connections", "nav.system", "nav.audit", "nav.rules", "nav.protect", "nav.mirror", "nav.learn", "nav.service", "nav.lists", "nav.proxy", "nav.network", "nav.logs", "nav.cluck", "nav.about"}
	for i, k := range navKeys {
		i := i
		a.nav[i] = a.button(T(k), roleNav, func() { a.showPage(i) })
	}
	a.btnToggle = a.button(T("btn.start"), rolePrimary, a.toggleProxy)
	a.hdrProxy = a.label("", roleGood)
	a.hdrKS = a.label("", roleMuted)
	a.hdrRoute = a.label("", roleMuted)

	// Dashboard
	a.building = pgDash
	a.dashTitle = a.label(T("dash.title"), roleTitle)
	for _, k := range []string{"dash.endpoints", "dash.epstatus", "dash.profiles", "dash.active", "dash.total", "dash.traffic", "dash.vpn", "dash.bypass", "Last event"} {
		key := T(k)
		if k == "Last event" {
			key = map[string]string{"da": "Seneste hændelse", "en": "Last event"}[i18n.Lang()]
		}
		a.dashKeys = append(a.dashKeys, a.label(key, roleMuted))
		a.dashVals = append(a.dashVals, a.label("", roleText))
	}
	a.dashRoutesT = a.label(T("dash.routes"), roleAccent)
	a.dashRoutes = a.label("", roleText)
	a.dashNote = a.label(T("dash.honesty"), roleMuted)
	a.dashAlert = a.label("", roleBad)
	a.dashStart = a.button(T("btn.start"), rolePrimary, a.toggleProxy)
	a.dashAck = a.button(T("dash.ack"), roleButton, func() {
		a.svcElevated(svcproto.ServiceExe, "ack --pause", "dash.ack.confirm")
		a.svw.next = time.Time{} // re-check soon
	})
	a.dashUpdate = a.button(T("upd.check"), roleButton, func() { a.checkUpdate(true) })
	a.dashRestore = a.button(T("svc.restore.btn"), rolePrimary, a.restoreLocks)
	a.dashForget = a.button(T("svc.forget.btn"), roleButton, a.forgetLocks)
	a.dashCopy = a.button(T("btn.copy"), roleButton, func() {
		if addrs := a.d.Gateway.Addrs(); len(addrs) > 0 && copyToClipboard(a.hwnd, strings.Join(addrs, ", ")) {
			a.notify(notify.Info, "copied", T("copied"), addrs[0], false)
		}
	})

	// Endpoints
	a.building = pgEndpoints
	a.buildEndpoints()

	// Connections
	a.building = pgConn
	a.connSearchLbl = a.label(T("conn.search"), roleMuted)
	a.connSearch = a.editCB("", 0, func() { a.refreshConns() })
	a.connFilter = a.combo([]string{T("conn.filter.all"), T("conn.filter.active"), T("conn.filter.blocked"), T("conn.filter.failed")}, 0, func() { a.refreshConns() })
	a.connList = a.list([]colDef{{"col.time", 70}, {"col.app", 130}, {"col.endpoint", 110}, {"col.pid", 55}, {"col.proto", 70}, {"col.dest", 210}, {"col.port", 50},
		{"col.route", 120}, {"col.status", 75}, {"col.up", 70}, {"col.down", 75}, {"col.duration", 65}, {"col.reason", 220}},
		a.connCell, a.connColor, func(r int) string {
			if r < len(a.conns) {
				return fmt.Sprint(a.conns[r].ID)
			}
			return ""
		})
	a.connBtns = []HWND{
		a.button(T("btn.blockhost"), roleDanger, func() { a.ruleFromConn(rules.Block, false, 0) }),
		a.button(T("btn.allowhost"), roleButton, func() { a.ruleFromConn(rules.Allow, false, 0) }),
		a.button(T("btn.allowhost1h"), roleButton, func() { a.ruleFromConn(rules.Allow, false, time.Hour) }),
		a.button(T("btn.blockapp"), roleDanger, func() { a.ruleFromConn(rules.Block, true, 0) }),
		a.button(T("btn.hardeverywhere"), roleDanger, a.hardDenyFromConn),
		a.button(T("btn.clear"), roleButton, func() { a.d.Mon.ClearHistory(); a.refreshConns() }),
	}

	// System monitor
	a.building = pgSys
	a.sysNote = a.label(T("sys.note"), roleMuted)
	a.sysSearch = a.editCB("", 0, func() { a.refreshSys(false) })
	a.sysUDP = a.check(T("sys.udp"), func() { a.refreshSys(true) })
	a.sysAuto = a.check(T("sys.auto"), nil)
	setChecked(a.sysAuto, true)
	a.sysRefresh = a.button(T("btn.refresh"), roleButton, func() { a.refreshSys(true) })
	a.sysBindBtn = a.button(T("bind.sysbtn"), roleButton, a.sysBind)
	a.sysList = a.list([]colDef{{"col.app", 160}, {"col.pid", 60}, {"col.proto", 55}, {"col.local", 190}, {"col.remote", 220}, {"col.state", 105}, {"col.protection", 230}},
		a.sysCell, a.sysColor, func(r int) string {
			if r < len(a.sys) {
				return a.sys[r].proto + a.sys[r].local + a.sys[r].remote
			}
			return ""
		})

	// Self-test
	a.building = pgAudit
	a.buildAudit()

	// Rules
	a.building = pgRules
	a.rulesNote = a.label(T("rules.note"), roleMuted)
	a.rulesProfLbl = a.label(T("rules.profile"), roleText)
	a.rulesProf = a.combo(nil, -1, a.selectRulesProfile)
	a.rulesDefLbl = a.label(T("rules.default"), roleText)
	a.rulesDef = a.combo([]string{T("rules.allowall"), T("rules.denyall")}, 0, a.setDefaultPolicy)
	a.rulesList = a.list([]colDef{{"col.on", 40}, {"col.action", 70}, {"col.host", 220}, {"col.ports", 90}, {"col.app", 140}, {"col.expires", 120}, {"col.hits", 55}, {"col.note", 200}},
		a.ruleCell, a.ruleColor, func(r int) string {
			if rs := a.cfg.Active().Rules; r < len(rs) {
				return rs[r].ID
			}
			return ""
		})
	for _, k := range []string{"rules.action", "rules.host", "rules.ports", "rules.app", "rules.note2", "rules.duration"} {
		a.ruleLbls = append(a.ruleLbls, a.label(T(k), roleMuted))
	}
	a.ruleAction = a.combo([]string{T("act.block"), T("act.allow")}, 0, nil)
	a.ruleHost = a.edit("", 0)
	a.rulePorts = a.edit("", 0)
	a.ruleApp = a.edit("", 0)
	a.ruleNoteE = a.edit("", 0)
	a.ruleDur = a.combo([]string{T("dur.perm"), T("dur.1h"), T("dur.24h")}, 0, nil)
	a.ruleAdd = a.button(T("btn.add"), rolePrimary, a.addRuleFromForm)
	a.ruleBtns = []HWND{
		a.button(T("btn.remove"), roleDanger, a.removeRule),
		a.button(T("btn.toggle"), roleButton, a.toggleRule),
		a.button(T("btn.up"), roleButton, func() { a.moveRule(-1) }),
		a.button(T("btn.down"), roleButton, func() { a.moveRule(1) }),
		a.button(T("btn.import"), roleButton, a.importProfile),
		a.button(T("btn.export"), roleButton, a.exportProfile),
	}

	// Blocklists
	a.building = pgProtect
	a.buildProtect()

	a.building = pgMirror
	a.buildMirror()
	a.building = pgLearn
	a.buildLearn()

	a.building = pgService
	a.buildService()

	a.building = pgLists
	a.buildLists()

	// Proxy & profiles
	a.building = pgProxy
	lbl := func(k string) HWND { h := a.label(T(k), roleMuted); a.pxLbls = append(a.pxLbls, h); return h }
	lbl("proxy.profile")
	a.pxProfile = a.combo(nil, -1, a.switchProfile)
	lbl("Name")
	setText(a.pxLbls[len(a.pxLbls)-1], map[string]string{"da": "Navn:", "en": "Name:"}[i18n.Lang()])
	a.pxName = a.edit("", 0)
	a.pxNew = a.button(T("btn.newprofile"), roleButton, a.newProfile)
	a.pxDup = a.button(T("btn.dupprofile"), roleButton, a.duplicateProfile)
	a.pxDel = a.button(T("btn.delprofile"), roleDanger, a.deleteProfile)
	lbl("proxy.upstream")
	a.pxUpType = a.combo([]string{T("proxy.uptype.none"), "HTTP", "SOCKS5"}, 0, a.syncProxyEnable)
	lbl("proxy.upaddr")
	a.pxUpAddr = a.edit("", 0)
	lbl("proxy.user")
	a.pxUser = a.edit("", 0)
	lbl("proxy.pass")
	a.pxPass = a.edit("", ES_PASSWORD)
	lbl("proxy.bind")
	a.pxBind = a.combo(nil, 0, nil)
	a.pxKS = a.check(T("proxy.ks"), a.syncProxyEnable)
	a.pxKSAdapter = a.combo(nil, 0, nil)
	a.pxDirect = a.check(T("proxy.direct"), nil)
	setStyleBits(a.pxDirect, 0x2000) // BS_MULTILINE: the explanation wraps instead of being cut
	a.pxLogModeLbl = a.label(T("proxy.logmode"), roleMuted)
	a.pxLogMode = a.combo([]string{T("log.all"), T("log.blocked"), T("log.off")}, 0, nil)
	a.pxDnsLbl = a.label(T("proxy.dns"), roleMuted)
	dnsItems := []string{T("dns.system")}
	for _, p := range dns.Presets {
		dnsItems = append(dnsItems, "DoH · "+p.Name)
	}
	dnsItems = append(dnsItems, T("dns.custom"))
	a.pxDnsMode = a.combo(dnsItems, 0, a.syncProxyEnable)
	a.pxDnsURLLbl = a.label(T("proxy.dnsurl"), roleMuted)
	a.pxDnsURL = a.edit("", 0)
	a.pxDnsFallback = a.check(T("proxy.dnsfallback"), nil)
	a.pxDNS = a.label(T("proxy.dnsnote"), roleMuted)
	a.pxLAN = a.check(T("proxy.allowlan"), nil)
	a.pxLog = a.check(T("proxy.logging"), nil)
	lbl("proxy.retention")
	a.pxRet = a.edit("", ES_NUMBER)
	a.pxOmit = a.check(T("proxy.omithosts"), nil)
	a.pxNotifyLbl = a.label(T("notify.level"), roleMuted)
	for i, k := range []string{"notify.c.info", "notify.c.blocked", "notify.c.security", "notify.c.critical"} {
		a.pxNCat[i] = a.check(T(k), nil)
	}
	a.pxTray = a.check(T("proxy.tray"), nil)
	a.pxAuto = a.check(T("proxy.autostart"), nil)
	a.pxWinStart = a.check(T("proxy.winstart"), func() {
		if checked(a.pxWinStart) && !checked(a.pxAuto) {
			setChecked(a.pxAuto, true) // starting with Windows is only useful with the proxy running
		}
	})
	a.pxUpdate = a.check(T("upd.atstart"), nil)
	lbl("proxy.theme")
	a.pxTheme = a.combo([]string{T("theme.dark"), T("theme.light")}, 0, nil)
	lbl("proxy.lang")
	a.pxLang = a.combo([]string{T("lang.auto"), "English", "Dansk"}, 0, nil)
	a.pxApply = a.button(T("btn.apply"), rolePrimary, a.applyProxyPage)
	a.pxSaved = a.label("", roleGood)
	a.pxImport = a.button(T("btn.import"), roleButton, a.importProfile)
	a.pxExport = a.button(T("btn.export"), roleButton, a.exportProfile)
	a.pxGuardHdr = a.label(T("guard.title"), roleText)
	a.pxPortsLbl = a.label(T("guard.ports"), roleMuted)
	a.pxPorts = a.edit("", 0)
	a.pxBlockLAN = a.check(T("guard.lan"), nil)
	a.pxTplNormal = a.button(T("guard.tpl.normal"), roleButton, func() { a.applyGuardTemplate(config.TemplateNormal) })
	a.pxTplStrict = a.button(T("guard.tpl.strict"), roleButton, func() { a.applyGuardTemplate(config.TemplateStrict) })
	a.pxLearn = a.check(T("guard.learn"), nil)
	a.pxTplLearning = a.button(T("guard.tpl.learning"), roleButton, func() { a.applyGuardTemplate(config.TemplateLearning) })
	a.pxTplLockdown = a.button(T("guard.tpl.lockdown"), roleButton, func() { a.applyGuardTemplate(config.TemplateLockdown) })
	a.pxGuardNote = a.label(T("guard.note"), roleMuted)

	// Network
	a.building = pgNet
	a.netNote = a.label(T("net.note"), roleMuted)
	a.netRefresh = a.button(T("btn.refresh"), roleButton, a.refreshNet)
	a.netList = a.list([]colDef{{"col.adapter", 220}, {"col.status", 70}, {"col.vpn", 100}, {"col.addrs", 420}, {"col.mtu", 60}},
		a.netCell, a.netColor, func(r int) string {
			if r < len(a.adapters) {
				return a.adapters[r].Name
			}
			return ""
		})

	// Logs
	a.building = pgLogs
	a.logNote = a.label(T("logs.note"), roleMuted)
	a.logSearch = a.edit("", 0)
	a.logGo = a.button(T("btn.search"), rolePrimary, a.searchLogs)
	a.logOpen = a.button(T("btn.openfolder"), roleButton, func() {
		os.MkdirAll(a.d.LogDir, 0o700)
		shellOpen(a.d.LogDir)
	})
	a.logOut = a.edit("", ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL|WS_VSCROLL|WS_HSCROLL)

	// The Morning Cluck
	a.building = pgCluck
	a.buildCluck()

	// About
	a.building = pgAbout
	a.aboutVer = a.label(version.Name+" "+version.Version, roleTitle)
	a.aboutText = a.edit(T("about.text"), ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL|WS_VSCROLL)
	a.aboutCfg = a.label("Config: "+a.d.Store.Path(), roleMuted)
	a.aboutLink = a.button(version.Repo, roleButton, func() { shellOpen(version.Repo) })
	a.aboutExport = a.button(T("cfg.export"), roleButton, a.exportSettings)
	a.aboutImport = a.button(T("cfg.import"), roleButton, a.importSettings)

	a.building = -1
	a.loadProxyPage()
	a.refreshNet()
	a.refreshRules()
}

func (a *App) fonts() {
	mk := func(h int, weight int) HFONT {
		f, _, _ := pCreateFontW.Call(uintptr(uint32(int32(-a.S(h)))), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, u16p("Segoe UI"))
		return f
	}
	a.font = mk(14, 400)
	a.fontBold = mk(14, 700)
	a.fontBig = mk(15, 500)
	a.fontTitle = mk(22, 700)
	m, _, _ := pCreateFontW.Call(uintptr(uint32(int32(-a.S(13)))), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0x31, u16p("Consolas"))
	a.fontMono = m
}

// ---------------------------------------------------------------- layout

func (a *App) layout() {
	var rc RECT
	pGetClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&rc)))
	W, H := int(rc.Right), int(rc.Bottom)
	S := a.S
	side := S(200)

	move(a.sidebar[0], S(20), S(18), side-S(30), S(32))
	// Nav buttons shrink a little in low windows so the last one never
	// runs under the start/stop button at the bottom.
	step := min(S(40), max((H-S(64)-S(66))/len(a.nav), S(28)))
	for i, h := range a.nav {
		move(h, S(10), S(64)+i*step, side-S(20), step-S(5))
	}
	move(a.btnToggle, S(10), H-S(56), side-S(20), S(40))

	x0, y0 := side+S(20), S(14)
	cw := W - x0 - S(20)
	move(a.hdrProxy, x0, y0, S(260), S(24))
	move(a.hdrKS, x0+S(270), y0, S(330), S(24))
	move(a.hdrRoute, x0+S(610), y0, max(cw-S(610), 0), S(24))
	y := y0 + S(42)
	ch := H - y - S(16)
	rowH, gap := S(26), S(10)

	switch a.page {
	case pgDash:
		move(a.dashTitle, x0, y, cw, S(32))
		alertH := S(8)
		if a.alertRows > 0 {
			alertH = a.alertRows*S(19) + S(6)
		}
		move(a.dashAlert, x0, y+S(38), cw, alertH)
		yy := y + S(38) + alertH
		if a.watchAckable() {
			move(a.dashAck, x0, yy, S(260), S(32))
			yy += S(40)
		}
		if len(a.svw.restore) > 0 {
			move(a.dashRestore, x0, yy, S(260), S(32))
			move(a.dashForget, x0+S(270), yy, S(170), S(32))
			yy += S(40)
		}
		yy += S(6)
		for i := range a.dashKeys {
			move(a.dashKeys[i], x0, yy, S(300), rowH)
			move(a.dashVals[i], x0+S(310), yy, cw-S(310), rowH)
			yy += S(30)
		}
		yy += S(8)
		move(a.dashRoutesT, x0, yy, cw, S(24))
		yy += S(26)
		// Each port's line can wrap to two lines (lock states are long):
		// give every port two lines so nothing is clipped.
		n := max(a.runningPorts(), 1)
		move(a.dashRoutes, x0, yy, cw, S(44)*n)
		yy += S(44)*n + S(10)
		move(a.dashNote, x0, yy, min(cw, S(820)), S(70))
		yy += S(84)
		move(a.dashStart, x0, yy, S(170), S(38))
		move(a.dashCopy, x0+S(180), yy, S(190), S(38))
		move(a.dashUpdate, x0+S(380), yy, S(260), S(38))
	case pgConn:
		move(a.connSearchLbl, x0, y+S(4), S(50), rowH)
		move(a.connSearch, x0+S(55), y, S(300), rowH)
		move(a.connFilter, x0+S(365), y, S(160), S(300))
		lh := ch - S(36) - S(48)
		move(a.connList.h, x0, y+S(36), cw, lh)
		bx := x0
		for _, b := range a.connBtns {
			move(b, bx, y+S(36)+lh+S(10), S(140), S(34))
			bx += S(148)
		}
	case pgSys:
		move(a.sysNote, x0, y, cw, S(40))
		move(a.sysSearch, x0, y+S(44), S(300), rowH)
		move(a.sysUDP, x0+S(312), y+S(44), S(100), rowH)
		move(a.sysAuto, x0+S(420), y+S(44), S(170), rowH)
		move(a.sysRefresh, x0+S(600), y+S(42), S(120), S(30))
		move(a.sysBindBtn, x0+S(730), y+S(42), S(260), S(30))
		move(a.sysList.h, x0, y+S(82), cw, ch-S(82))
	case pgRules:
		move(a.rulesNote, x0, y, cw, S(40))
		move(a.rulesProfLbl, x0, y+S(48), S(140), rowH)
		move(a.rulesProf, x0+S(145), y+S(44), S(260), S(300))
		move(a.rulesDefLbl, x0+S(420), y+S(48), S(140), rowH)
		move(a.rulesDef, x0+S(565), y+S(44), S(260), S(300))
		formH := S(130)
		lh := ch - S(82) - formH
		move(a.rulesList.h, x0, y+S(82), cw, lh)
		fy := y + S(82) + lh + S(10)
		widths := []int{110, 220, 100, 150, 170, 110}
		fx := x0
		ctrls := []HWND{a.ruleAction, a.ruleHost, a.rulePorts, a.ruleApp, a.ruleNoteE, a.ruleDur}
		for i, w := range widths {
			move(a.ruleLbls[i], fx, fy, S(w), S(20))
			hh := rowH
			if ctrls[i] == a.ruleAction || ctrls[i] == a.ruleDur {
				hh = S(200)
			}
			move(ctrls[i], fx, fy+S(22), S(w), hh)
			fx += S(w) + gap
		}
		move(a.ruleAdd, fx, fy+S(20), S(130), S(30))
		bx := x0
		for _, b := range a.ruleBtns {
			move(b, bx, fy+S(64), S(150), S(32))
			bx += S(158)
		}
	case pgProxy:
		lx, fx2, colW := x0, x0+S(190), S(300)
		rx := x0 + S(530)
		yy := y
		row := func(lblIdx int, ctrl HWND, w int, combo bool) {
			move(a.pxLbls[lblIdx], lx, yy+S(4), S(185), rowH)
			hh := rowH
			if combo {
				hh = S(260)
			}
			move(ctrl, fx2, yy, w, hh)
			yy += S(34)
		}
		row(0, a.pxProfile, colW, true)
		row(1, a.pxName, colW, false)
		move(a.pxNew, fx2, yy, S(96), S(30))
		move(a.pxDup, fx2+S(102), yy, S(96), S(30))
		move(a.pxDel, fx2+S(204), yy, S(96), S(30))
		yy += S(44)
		row(2, a.pxUpType, colW, true)
		row(3, a.pxUpAddr, colW, false)
		row(4, a.pxUser, colW, false)
		row(5, a.pxPass, colW, false)
		row(6, a.pxBind, colW, true)
		move(a.pxKS, lx, yy, S(490), rowH)
		yy += S(30)
		move(a.pxKSAdapter, fx2, yy, colW, S(260))
		yy += S(36)
		move(a.pxDirect, lx, yy, S(490), S(40))
		yy += S(46)
		move(a.pxLogModeLbl, lx, yy+S(4), S(185), rowH)
		move(a.pxLogMode, fx2, yy, colW, S(200))
		yy += S(38)
		move(a.pxDnsLbl, lx, yy+S(4), S(185), rowH)
		move(a.pxDnsMode, fx2, yy, colW, S(320))
		yy += S(34)
		move(a.pxDnsURLLbl, lx, yy+S(4), S(185), rowH)
		move(a.pxDnsURL, fx2, yy, colW, rowH)
		yy += S(32)
		move(a.pxDnsFallback, lx, yy, S(490), rowH)
		yy += S(32)
		move(a.pxDNS, lx, yy, S(490), S(110)) // room for the whole warning (it was cut in rc.2)

		yy = y
		rlx, rfx := rx, rx+S(200)
		rw := max(cw-(rfx-x0), S(200))
		_ = rw
		for _, c := range []HWND{a.pxLAN, a.pxLog} {
			move(c, rlx, yy, cw-(rlx-x0), rowH)
			yy += S(30)
		}
		move(a.pxLbls[7], rlx, yy+S(4), S(195), rowH)
		move(a.pxRet, rfx, yy, S(80), rowH)
		yy += S(34)
		for _, c := range []HWND{a.pxOmit, a.pxTray, a.pxAuto, a.pxWinStart, a.pxUpdate} {
			move(c, rlx, yy, cw-(rlx-x0), rowH)
			yy += S(30)
		}
		yy += S(4)
		move(a.pxNotifyLbl, rlx, yy+S(4), cw-(rlx-x0), rowH)
		yy += S(30)
		for _, c := range a.pxNCat {
			move(c, rlx+S(16), yy, cw-(rlx-x0)-S(16), rowH)
			yy += S(28)
		}
		yy += S(6)
		yy += S(6)
		move(a.pxLbls[8], rlx, yy+S(4), S(195), rowH)
		move(a.pxTheme, rfx, yy, S(200), S(200))
		yy += S(34)
		move(a.pxLbls[9], rlx, yy+S(4), S(195), rowH)
		move(a.pxLang, rfx, yy, S(200), S(200))
		yy += S(50)
		move(a.pxApply, rlx, yy, S(180), S(38))
		move(a.pxSaved, rlx+S(195), yy+S(8), S(300), rowH)
		yy += S(50)
		move(a.pxImport, rlx, yy, S(180), S(32))
		move(a.pxExport, rlx+S(190), yy, S(180), S(32))
		yy += S(48)
		gw := max(cw-(rlx-x0)-S(8), S(200)) // never wider than the visible page
		move(a.pxGuardHdr, rlx, yy, gw, rowH)
		yy += S(30)
		move(a.pxPortsLbl, rlx, yy+S(4), S(195), rowH)
		move(a.pxPorts, rfx, yy, S(200), rowH)
		yy += S(34)
		move(a.pxBlockLAN, rlx, yy, gw, rowH)
		yy += S(30)
		move(a.pxLearn, rlx, yy, gw, rowH)
		yy += S(32)
		move(a.pxTplNormal, rlx, yy, S(180), S(30))
		move(a.pxTplStrict, rlx+S(190), yy, S(180), S(30))
		yy += S(36)
		move(a.pxTplLearning, rlx, yy, S(180), S(30))
		move(a.pxTplLockdown, rlx+S(190), yy, S(180), S(30))
		yy += S(38)
		move(a.pxGuardNote, rlx, yy, gw, S(120))
	case pgEndpoints:
		a.layoutEndpoints(x0, y, cw, ch)
	case pgLists:
		a.layoutLists(x0, y, cw, ch)
	case pgProtect:
		a.layoutProtect(x0, y, cw, ch)
	case pgMirror:
		a.layoutMirror(x0, y, cw, ch)
	case pgLearn:
		a.layoutLearn(x0, y, cw, ch)
	case pgService:
		a.layoutService(x0, y, cw, ch)
	case pgAudit:
		a.layoutAudit(x0, y, cw, ch)
	case pgNet:
		move(a.netNote, x0, y, cw-S(140), S(40))
		move(a.netRefresh, x0+cw-S(120), y, S(120), S(30))
		move(a.netList.h, x0, y+S(50), cw, ch-S(50))
	case pgLogs:
		move(a.logNote, x0, y, cw, S(24))
		move(a.logSearch, x0, y+S(32), S(320), rowH)
		move(a.logGo, x0+S(330), y+S(30), S(110), S(30))
		move(a.logOpen, x0+S(450), y+S(30), S(170), S(30))
		move(a.logOut, x0, y+S(72), cw, ch-S(72))
	case pgCluck:
		a.layoutCluck(x0, y, cw, ch)
	case pgAbout:
		move(a.aboutVer, x0, y, cw, S(34))
		move(a.aboutText, x0, y+S(44), cw, ch-S(44)-S(90))
		move(a.aboutCfg, x0, H-S(16)-S(80), cw, rowH)
		move(a.aboutLink, x0, H-S(16)-S(46), S(420), S(34))
		move(a.aboutExport, x0+S(430), H-S(16)-S(46), S(220), S(34))
		move(a.aboutImport, x0+S(660), H-S(16)-S(46), S(220), S(34))
	}
	// Repaint the window and every child: a wrapped label that got narrower
	// otherwise leaves the old text beside it (seen on the Service page).
	pRedrawWindow.Call(a.hwnd, 0, 0, RDW_INVALIDATE|RDW_ERASE|RDW_ALLCHILDREN)
}

func (a *App) showPage(p int) {
	for i := 0; i < numPages; i++ {
		for _, h := range a.pages[i] {
			if i != p {
				show(h, false)
			}
		}
	}
	a.page = p
	a.layout()
	for _, h := range a.pages[p] {
		show(h, true)
	}
	if p == pgDash {
		show(a.dashAck, a.watchAckable())
		show(a.dashRestore, len(a.svw.restore) > 0)
		show(a.dashForget, len(a.svw.restore) > 0)
	}
	for _, h := range a.nav {
		pInvalidateRect.Call(h, 0, 1)
	}
	for _, h := range append(append(append([]HWND{}, a.sidebar...), a.nav[:]...), a.btnToggle, a.hdrProxy, a.hdrKS, a.hdrRoute) {
		show(h, true)
	}
	switch p {
	case pgSys:
		a.refreshSys(true)
	case pgNet:
		a.refreshNet()
	case pgProxy:
		a.loadProxyPage()
	case pgRules:
		a.refreshRules()
	case pgEndpoints:
		a.refreshEndpoints(true)
	case pgLists:
		a.refreshLists()
	case pgProtect:
		a.refreshProtect()
	case pgMirror:
		a.refreshMirror()
	case pgLearn:
		a.refreshLearn(true)
	case pgService:
		a.svcRefresh()
	case pgConn:
		a.refreshConns()
	}
}

// ---------------------------------------------------------------- theme

func (a *App) applyTheme() {
	a.dark = a.cfg.UI.Theme != "light"
	if a.dark {
		a.pal = darkPalette
	} else {
		a.pal = lightPalette
	}
	for _, b := range []HBRUSH{a.brBg, a.brPanel, a.brEdit} {
		if b != 0 {
			pDeleteObject.Call(b)
		}
	}
	a.brBg, _, _ = pCreateSolidBrush.Call(uintptr(a.pal.bg))
	a.brPanel, _, _ = pCreateSolidBrush.Call(uintptr(a.pal.panel))
	a.brEdit, _, _ = pCreateSolidBrush.Call(uintptr(a.pal.edit))

	v := int32(0)
	if a.dark {
		v = 1
	}
	if r, _, _ := pDwmSetWindowAttribute.Call(a.hwnd, 20, uintptr(unsafe.Pointer(&v)), 4); r != 0 {
		pDwmSetWindowAttribute.Call(a.hwnd, 19, uintptr(unsafe.Pointer(&v)), 4)
	}
	for h := range a.lists {
		if a.dark {
			setWindowTheme(h, "DarkMode_Explorer", nil)
			hdr := send(h, LVM_GETHEADER, 0, 0)
			setWindowTheme(hdr, "DarkMode_ItemsView", nil)
		} else {
			setWindowTheme(h, "Explorer", nil)
			hdr := send(h, LVM_GETHEADER, 0, 0)
			setWindowTheme(hdr, "Explorer", nil)
		}
		send(h, LVM_SETBKCOLOR, 0, uintptr(a.pal.edit))
		send(h, LVM_SETTEXTBKCOLOR, 0, uintptr(a.pal.edit))
		send(h, LVM_SETTEXTCOLOR, 0, uintptr(a.pal.text))
	}
	for _, h := range a.combos {
		if a.dark {
			setWindowTheme(h, "DarkMode_CFD", nil)
		} else {
			setWindowTheme(h, "", nil)
		}
	}
	for h := range a.edits {
		if a.dark {
			setWindowTheme(h, "DarkMode_Explorer", nil) // dark scrollbars on multiline edits
		} else {
			setWindowTheme(h, "Explorer", nil)
		}
	}
	pInvalidateRect.Call(a.hwnd, 0, 1)
	for _, h := range a.all {
		pInvalidateRect.Call(h, 0, 1)
	}
}

func (a *App) colorOf(r role) COLORREF {
	switch r {
	case roleMuted:
		return a.pal.muted
	case roleAccent, roleSidebar:
		return a.pal.accent
	case roleGood:
		return a.pal.good
	case roleBad:
		return a.pal.bad
	}
	return a.pal.text
}

func (a *App) drawButton(di *DRAWITEMSTRUCT) {
	r := a.roles[di.HwndItem]
	bg := a.pal.button
	fg := a.pal.text
	pressed := di.ItemState&ODS_SELECTED != 0
	switch r {
	case roleNav:
		bg = a.pal.panel
		for i, h := range a.nav {
			if h == di.HwndItem && i == a.page {
				bg = a.pal.selection
				fg = a.pal.accent
			}
		}
	case rolePrimary:
		bg, fg = a.pal.accent, rgb(0x1a, 0x1a, 0x1a)
		if di.HwndItem == a.btnToggle || di.HwndItem == a.dashStart {
			if a.d.Gateway.Wanted() {
				bg, fg = a.pal.button, a.pal.text
			}
		}
	case roleDanger:
		fg = a.pal.bad
	}
	if pressed {
		bg = a.pal.buttonHot
	}
	if di.ItemState&ODS_DISABLED != 0 {
		fg = a.pal.muted
	}
	br, _, _ := pCreateSolidBrush.Call(uintptr(bg))
	pFillRect.Call(di.HDC, uintptr(unsafe.Pointer(&di.RcItem)), br)
	pDeleteObject.Call(br)
	if r == roleNav {
		for i, h := range a.nav {
			if h == di.HwndItem && i == a.page {
				bar := di.RcItem
				bar.Right = bar.Left + int32(a.S(4))
				ab, _, _ := pCreateSolidBrush.Call(uintptr(a.pal.accent))
				pFillRect.Call(di.HDC, uintptr(unsafe.Pointer(&bar)), ab)
				pDeleteObject.Call(ab)
			}
		}
	}
	pSetBkMode.Call(di.HDC, TRANSPARENT)
	pSetTextColor.Call(di.HDC, uintptr(fg))
	font := a.font
	if r == roleNav {
		font = a.fontBig
	} else if r == rolePrimary {
		font = a.fontBold
	}
	old, _, _ := pSelectObject.Call(di.HDC, font)
	txt := getText(di.HwndItem)
	rc := di.RcItem
	flags := uintptr(DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS)
	if r == roleNav {
		rc.Left += int32(a.S(16))
	} else {
		flags |= DT_CENTER
	}
	pDrawTextW.Call(di.HDC, u16p(txt), ^uintptr(0), uintptr(unsafe.Pointer(&rc)), flags)
	pSelectObject.Call(di.HDC, old)
}

// ---------------------------------------------------------------- window proc

func wndProc(hwnd HWND, msg uint32, wp, lp uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			// Never let a UI bug take the proxy down silently: record it and keep running.
			reportPanic(r)
			ret = 0
		}
	}()
	a := theApp
	if a == nil || !a.ready {
		r, _, _ := pDefWindowProcW.Call(hwnd, uintptr(msg), wp, lp)
		return r
	}
	switch msg {
	case WM_SIZE:
		if wp != 1 { // not minimized
			a.layout()
		}
		return 0
	case WM_GETMINMAXINFO:
		mm := (*[10]int32)(unsafe.Pointer(lp))
		mm[6], mm[7] = int32(a.S(1000)), int32(a.S(660))
		return 0
	case WM_ERASEBKGND:
		var rc RECT
		pGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
		pFillRect.Call(wp, uintptr(unsafe.Pointer(&rc)), a.brBg)
		side := rc
		side.Right = int32(a.S(200))
		pFillRect.Call(wp, uintptr(unsafe.Pointer(&side)), a.brPanel)
		return 1
	case WM_CTLCOLORSTATIC, WM_CTLCOLOREDIT, WM_CTLCOLORLISTBOX, WM_CTLCOLORBTN:
		h := HWND(lp)
		pSetTextColor.Call(wp, uintptr(a.colorOf(a.roles[h])))
		if a.edits[h] || msg == WM_CTLCOLOREDIT || msg == WM_CTLCOLORLISTBOX {
			pSetBkColor.Call(wp, uintptr(a.pal.edit))
			pSetTextColor.Call(wp, uintptr(a.pal.text))
			return a.brEdit
		}
		if a.roles[h] == roleSidebar {
			pSetBkColor.Call(wp, uintptr(a.pal.panel))
			return a.brPanel
		}
		pSetBkColor.Call(wp, uintptr(a.pal.bg))
		return a.brBg
	case WM_DRAWITEM:
		a.drawButton((*DRAWITEMSTRUCT)(unsafe.Pointer(lp)))
		return 1
	case WM_COMMAND:
		id := uintptr(lowWord(wp))
		code := highWord(wp)
		if lp == 0 && code == 0 { // menu
			a.onMenu(id)
			return 0
		}
		if f := a.handlers[id]; f != nil {
			f(code)
		}
		return 0
	case WM_NOTIFY:
		return a.onNotify(lp)
	case WM_TIMER:
		a.tick()
		return 0
	case trayMsg:
		switch uint32(lp & 0xFFFF) {
		case WM_LBUTTONUP, WM_LBUTTONDBLCLK:
			a.restore()
		case WM_RBUTTONUP:
			a.trayMenu()
		}
		return 0
	case WM_CLOSE:
		if a.cfg.UI.MinimizeToTray && !a.quitting {
			show(hwnd, false)
			if !a.trayHintDone {
				a.trayHintDone = true
				a.notify(notify.Info, "tray.hidden", version.Name, i18n.T("tray.hidden"), false)
			}
			return 0
		}
		a.exit()
		return 0
	case WM_DESTROY:
		a.stopCluck() // a running watch ends cleanly, so its paper is complete
		pShellNotifyIconW.Call(NIM_DELETE, uintptr(unsafe.Pointer(&a.tray)))
		pPostQuitMessage.Call(0)
		return 0
	}
	if a.taskbarMsg != 0 && msg == a.taskbarMsg {
		a.addTray() // Explorer restarted
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, uintptr(msg), wp, lp)
	return r
}

func (a *App) onNotify(lp uintptr) uintptr {
	from := nmFrom(lp)
	code := nmCode(lp)
	v := a.lists[from]
	if v == nil {
		return 0
	}
	switch code {
	case LVN_GETDISPINFOW:
		di := (*NMLVDISPINFOW)(unsafe.Pointer(lp))
		if di.Item.Mask&LVIF_TEXT != 0 && di.Item.PszText != nil && di.Item.CchTextMax > 0 {
			s := ""
			if r := int(di.Item.IItem); r >= 0 && r < v.n {
				s = v.cell(r, int(di.Item.ISubItem))
			}
			u := utf16.Encode([]rune(s))
			buf := unsafe.Slice(di.Item.PszText, di.Item.CchTextMax)
			n := min(len(u), int(di.Item.CchTextMax)-1)
			copy(buf, u[:n])
			buf[n] = 0
		}
		return 0
	case NM_CUSTOMDRAW:
		cd := (*NMLVCUSTOMDRAW)(unsafe.Pointer(lp))
		switch cd.DwDrawStage {
		case CDDS_PREPAINT:
			return CDRF_NOTIFYITEMDRAW
		case CDDS_ITEMPREPAINT:
			if v.color != nil {
				if r := int(cd.DwItemSpec); r < v.n {
					if c, ok := v.color(r); ok {
						cd.ClrText = c
						return CDRF_NEWFONT
					}
				}
			}
		}
		return CDRF_DODEFAULT
	case LVN_ITEMCHANGED:
		nl := (*NMLISTVIEW)(unsafe.Pointer(lp))
		if v.onSelect != nil && nl.UNewState&LVIS_SELECTED != 0 && nl.UOldState&LVIS_SELECTED == 0 {
			v.onSelect(int(nl.IItem))
		}
	}
	return 0
}

// ---------------------------------------------------------------- tray

func (a *App) addTray() {
	a.tray = NOTIFYICONDATAW{HWnd: a.hwnd, UID: 1, UFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP, UCallbackMessage: trayMsg, HIcon: a.iconSmall}
	a.tray.CbSize = uint32(unsafe.Sizeof(a.tray))
	copy(a.tray.SzTip[:127], utf16.Encode([]rune(version.Name)))
	pShellNotifyIconW.Call(NIM_ADD, uintptr(unsafe.Pointer(&a.tray)))
}

func (a *App) setTrayTip(s string) {
	if s == a.trayTip {
		return
	}
	a.trayTip = s
	a.tray.UFlags = NIF_TIP
	a.tray.SzTip = [128]uint16{}
	u := utf16.Encode([]rune(s))
	copy(a.tray.SzTip[:127], u[:min(len(u), 127)])
	pShellNotifyIconW.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&a.tray)))
}

func (a *App) balloon(title, text string, warn bool) {
	n := a.tray
	n.UFlags = NIF_INFO
	n.SzInfo = [256]uint16{}
	n.SzInfoTitle = [64]uint16{}
	u := utf16.Encode([]rune(text))
	copy(n.SzInfo[:255], u[:min(len(u), 255)])
	t := utf16.Encode([]rune(title))
	copy(n.SzInfoTitle[:63], t[:min(len(t), 63)])
	n.DwInfoFlags = NIIF_INFO
	if warn {
		n.DwInfoFlags = NIIF_WARNING
	}
	pShellNotifyIconW.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&n)))
}

const (
	menuShow   = 1
	menuToggle = 2
	menuExit   = 3
)

func (a *App) trayMenu() {
	m, _, _ := pCreatePopupMenu.Call()
	pAppendMenuW.Call(m, MF_STRING, menuShow, u16p(i18n.T("tray.show")))
	pAppendMenuW.Call(m, MF_STRING, menuToggle, u16p(i18n.T("tray.toggle")))
	pAppendMenuW.Call(m, MF_SEPARATOR, 0, 0)
	pAppendMenuW.Call(m, MF_STRING, menuExit, u16p(i18n.T("tray.exit")))
	var pt POINT
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForegroundWindow.Call(a.hwnd)
	cmd, _, _ := pTrackPopupMenu.Call(m, TPM_RIGHTBUTTON|TPM_RETURNCMD, uintptr(pt.X), uintptr(pt.Y), 0, a.hwnd, 0)
	pPostMessageW.Call(a.hwnd, WM_NULL, 0, 0)
	pDestroyMenu.Call(m)
	a.onMenu(cmd)
}

func (a *App) onMenu(id uintptr) {
	switch id {
	case menuShow:
		a.restore()
	case menuToggle:
		a.toggleProxy()
	case menuExit:
		a.exit()
	}
}

func (a *App) restore() {
	pShowWindow.Call(a.hwnd, SW_RESTORE)
	pShowWindow.Call(a.hwnd, SW_SHOW)
	pSetForegroundWindow.Call(a.hwnd)
}

func (a *App) exit() {
	a.quitting = true
	a.d.Gateway.StopAll()
	a.d.Mon.SetLogging(monitor.LogOptions{}) // flush/close log file
	pDestroyWindow.Call(a.hwnd)
}

// ---------------------------------------------------------------- actions

func (a *App) toggleProxy() {
	if a.loading != nil {
		// Blocklists are still loading: never start without them. Remember
		// the wish; loadingDone starts the endpoints once loading finished.
		a.startAfterLoad = !a.startAfterLoad
		a.tick()
		return
	}
	if a.d.Gateway.Wanted() {
		a.d.Gateway.StopAll()
	} else {
		a.d.Gateway.Apply(a.cfg, true)
		var errs []string
		for _, st := range a.d.Gateway.Statuses() {
			if st.Err != "" {
				errs = append(errs, st.Name+": "+st.Err)
			}
		}
		if len(errs) > 0 {
			msgBox(a.hwnd, strings.Join(errs, "\n"), i18n.T("err"), MB_ICONWARNING)
		}
	}
	a.tick()
}

func (a *App) save() bool {
	a.cfg.Active().Rules = rules.PruneExpired(a.cfg.Active().Rules, time.Now())
	if err := a.d.Store.Update(a.cfg); err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		a.cfg = a.d.Store.Get()
		return false
	}
	a.applyRuntime()
	return true
}

// applyRuntime pushes the saved config into the running backend. Endpoints
// keep their running/stopped state; changed ones are restarted individually.
func (a *App) applyRuntime() {
	if a.loading == nil {
		// While loading, loadingDone applies the (then current) config.
		a.d.Gateway.Apply(a.cfg, a.d.Gateway.Wanted())
	}
	a.d.Mon.SetLogging(monitor.LogOptions{Enabled: a.cfg.Logging.Enabled, Dir: a.d.LogDir, RetentionDays: a.cfg.Logging.RetentionDays, OmitHosts: a.cfg.Logging.OmitHosts})
}

func (a *App) refreshRules() {
	p := a.cfg.Active()
	var names []string
	psel := 0
	for i, pr := range a.cfg.Profiles {
		names = append(names, pr.Name)
		if pr.Name == p.Name {
			psel = i
		}
	}
	comboSet(a.rulesProf, names, psel)
	sel := 0
	if p.DefaultPolicy == rules.Block {
		sel = 1
	}
	send(a.rulesDef, CB_SETCURSEL, uintptr(sel), 0)
	a.update(a.rulesList, func() int { return len(p.Rules) })
}

func (a *App) setDefaultPolicy() {
	p := a.cfg.Active()
	if comboSel(a.rulesDef) == 1 {
		p.DefaultPolicy = rules.Block
	} else {
		p.DefaultPolicy = rules.Allow
	}
	a.save()
	a.refreshRules()
}

func (a *App) addRule(r rules.Rule) { a.addRuleTo(a.cfg.ActiveProfile, r) }

// addRuleTo adds a rule to a specific profile (e.g. the profile of the
// endpoint a connection arrived on) and selects that profile for editing.
func (a *App) addRuleTo(profile string, r rules.Rule) {
	r.ID = config.NewID()
	r.Enabled = true
	if err := r.Validate(); err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		return
	}
	if a.cfg.Profile(profile) != nil {
		a.cfg.ActiveProfile = profile
	}
	p := a.cfg.Active()
	// New rules go first so they take effect over older, broader ones.
	p.Rules = append([]rules.Rule{r}, p.Rules...)
	if a.save() {
		a.refreshRules()
		setSel(a.rulesList.h, 0)
	}
}

func (a *App) addRuleFromForm() {
	r := rules.Rule{Action: rules.Block, Host: strings.TrimSpace(getText(a.ruleHost)), Ports: strings.TrimSpace(getText(a.rulePorts)),
		App: strings.TrimSpace(getText(a.ruleApp)), Note: strings.TrimSpace(getText(a.ruleNoteE))}
	if comboSel(a.ruleAction) == 1 {
		r.Action = rules.Allow
	}
	if r.Host == "" && r.Ports == "" && r.App == "" {
		msgBox(a.hwnd, rules.ErrEmpty.Error(), i18n.T("err"), MB_ICONWARNING)
		return
	}
	switch comboSel(a.ruleDur) {
	case 1:
		t := time.Now().Add(time.Hour)
		r.Expires = &t
	case 2:
		t := time.Now().Add(24 * time.Hour)
		r.Expires = &t
	}
	a.addRule(r)
	for _, h := range []HWND{a.ruleHost, a.rulePorts, a.ruleApp, a.ruleNoteE} {
		setText(h, "")
	}
}

func (a *App) selectedRule() int {
	i := selIndex(a.rulesList.h)
	if i < 0 || i >= len(a.cfg.Active().Rules) {
		msgBox(a.hwnd, i18n.T("select.first"), version.Name, MB_ICONINFO)
		return -1
	}
	return i
}

func (a *App) removeRule() {
	if i := a.selectedRule(); i >= 0 {
		p := a.cfg.Active()
		p.Rules = append(p.Rules[:i], p.Rules[i+1:]...)
		a.save()
		a.refreshRules()
	}
}

func (a *App) toggleRule() {
	if i := a.selectedRule(); i >= 0 {
		p := a.cfg.Active()
		p.Rules[i].Enabled = !p.Rules[i].Enabled
		a.save()
		a.refreshRules()
	}
}

func (a *App) moveRule(d int) {
	i := a.selectedRule()
	if i < 0 {
		return
	}
	p := a.cfg.Active()
	j := i + d
	if j < 0 || j >= len(p.Rules) {
		return
	}
	p.Rules[i], p.Rules[j] = p.Rules[j], p.Rules[i]
	a.save()
	a.refreshRules()
	setSel(a.rulesList.h, j)
}

func (a *App) ruleFromConn(act rules.Action, byApp bool, dur time.Duration) {
	i := selIndex(a.connList.h)
	if i < 0 || i >= len(a.conns) {
		msgBox(a.hwnd, i18n.T("select.first"), version.Name, MB_ICONINFO)
		return
	}
	c := a.conns[i]
	r := rules.Rule{Action: act, Host: c.Host, Note: "from connection monitor"}
	if byApp {
		if c.App == "" {
			msgBox(a.hwnd, i18n.T("unknown"), version.Name, MB_ICONINFO)
			return
		}
		r = rules.Rule{Action: act, App: c.App, Note: "from connection monitor"}
	}
	if dur > 0 {
		t := time.Now().Add(dur)
		r.Expires = &t
	}
	a.addRuleTo(c.Profile, r)
	a.notify(notify.Info, "rule.added", i18n.T("rule.added"), fmt.Sprintf(i18n.T("rule.addedto"), c.Profile), false)
}

// hardDenyFromConn adds the selected connection's host as a HARD DENY rule
// (emergency block on every endpoint).
func (a *App) hardDenyFromConn() {
	i := selIndex(a.connList.h)
	if i < 0 || i >= len(a.conns) {
		msgBox(a.hwnd, i18n.T("select.first"), version.Name, MB_ICONINFO)
		return
	}
	a.addHardDeny(rules.Rule{Host: a.conns[i].Host, Note: "emergency block from connection monitor"})
}

func (a *App) importProfile() {
	path, ok := fileDialog(a.hwnd, false, i18n.T("btn.import"), "")
	if !ok {
		return
	}
	p, err := config.ImportProfile(path)
	if err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		return
	}
	base := p.Name
	for n := 2; a.cfg.Profile(p.Name) != nil; n++ {
		p.Name = fmt.Sprintf("%s (%d)", base, n)
	}
	a.cfg.Profiles = append(a.cfg.Profiles, p)
	a.cfg.ActiveProfile = p.Name
	a.save()
	a.loadProxyPage()
	a.refreshRules()
}

func (a *App) exportProfile() {
	p := a.cfg.Active()
	path, ok := fileDialog(a.hwnd, true, i18n.T("btn.export"), "cluckify-"+safeName(p.Name)+".json")
	if !ok {
		return
	}
	if err := config.ExportProfile(*p, path); err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
	}
}

func safeName(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, s)
}

func (a *App) selectRulesProfile() {
	i := comboSel(a.rulesProf)
	if i < 0 || i >= len(a.cfg.Profiles) {
		return
	}
	a.cfg.ActiveProfile = a.cfg.Profiles[i].Name
	a.save()
	a.refreshRules()
}

// ---------------------------------------------------------------- proxy page

func (a *App) loadProxyPage() {
	c := a.cfg
	p := c.Active()
	var names []string
	sel := 0
	for i, pr := range c.Profiles {
		names = append(names, pr.Name)
		if pr.Name == c.ActiveProfile {
			sel = i
		}
	}
	comboSet(a.pxProfile, names, sel)
	setText(a.pxName, p.Name)
	ut := 0
	switch p.Upstream.Type {
	case "http":
		ut = 1
	case "socks5":
		ut = 2
	}
	send(a.pxUpType, CB_SETCURSEL, uintptr(ut), 0)
	setText(a.pxUpAddr, p.Upstream.Address)
	setText(a.pxUser, p.Upstream.Username)
	setText(a.pxPass, p.Upstream.Password)

	ads, _ := netinfo.List()
	var all []string
	for _, ad := range ads {
		if !ad.Loopback {
			all = append(all, ad.Name)
		}
	}
	withSel := func(list []string, want string) ([]string, int) {
		out := append([]string{}, list...)
		idx := -1
		for i, n := range out {
			if n == want {
				idx = i
			}
		}
		if want != "" && idx < 0 {
			out = append([]string{want}, out...)
			idx = 0
		}
		return out, idx
	}
	bind, bi := withSel(all, p.BindAdapter)
	a.bindNames = append([]string{""}, bind...)
	comboSet(a.pxBind, append([]string{i18n.T("proxy.anyadapter")}, bind...), bi+1)
	ks, ki := withSel(all, p.KillSwitch.Adapter)
	if ki < 0 {
		// Preselect the first likely-VPN adapter as a convenience.
		for i, n := range ks {
			if netinfo.LooksLikeVPN(n) {
				ki = i
				break
			}
		}
	}
	a.ksNames = ks
	comboSet(a.pxKSAdapter, ks, ki)
	setChecked(a.pxKS, p.KillSwitch.Enabled)
	setChecked(a.pxDirect, !p.DenyDirect)
	setText(a.pxPorts, p.Guard.AllowedPorts)
	setChecked(a.pxBlockLAN, p.Guard.BlockLAN)
	setChecked(a.pxLearn, p.Learning)
	a.tplPolicy = ""
	lm := 0
	switch p.LogMode {
	case "blocked":
		lm = 1
	case "off":
		lm = 2
	}
	send(a.pxLogMode, CB_SETCURSEL, uintptr(lm), 0)
	dsel := 0
	if p.DNS.Mode == "doh" {
		dsel = len(dns.Presets) + 1 // custom
		for i, pr := range dns.Presets {
			if pr.ID == p.DNS.Preset {
				dsel = i + 1
			}
		}
	}
	send(a.pxDnsMode, CB_SETCURSEL, uintptr(dsel), 0)
	setText(a.pxDnsURL, p.DNS.URL)
	setChecked(a.pxDnsFallback, p.DNS.AllowFallback)
	setChecked(a.pxLAN, c.AllowLAN)
	setChecked(a.pxLog, c.Logging.Enabled)
	setText(a.pxRet, fmt.Sprint(c.Logging.RetentionDays))
	setChecked(a.pxOmit, c.Logging.OmitHosts)
	nc := c.UI.Categories()
	for i, on := range []bool{nc.Info, nc.Blocked, nc.Security, nc.Critical} {
		setChecked(a.pxNCat[i], on)
	}
	setChecked(a.pxTray, c.UI.MinimizeToTray)
	setChecked(a.pxAuto, c.UI.StartProxy)
	setChecked(a.pxUpdate, c.UI.CheckUpdates)
	_, thisCopy := winapi.Autostart()
	setChecked(a.pxWinStart, thisCopy)
	th := 0
	if c.UI.Theme == "light" {
		th = 1
	}
	send(a.pxTheme, CB_SETCURSEL, uintptr(th), 0)
	lg := 0
	switch c.UI.Language {
	case "en":
		lg = 1
	case "da":
		lg = 2
	}
	send(a.pxLang, CB_SETCURSEL, uintptr(lg), 0)
	a.syncProxyEnable()
}

func (a *App) syncProxyEnable() {
	up := comboSel(a.pxUpType) > 0
	for _, h := range []HWND{a.pxUpAddr, a.pxUser, a.pxPass} {
		enable(h, up)
	}
	enable(a.pxKSAdapter, checked(a.pxKS))
	d := comboSel(a.pxDnsMode)
	enable(a.pxDnsURL, d == len(dns.Presets)+1)
	enable(a.pxDnsFallback, d > 0)
}

func (a *App) applyProxyPage() {
	c := a.d.Store.Get()
	p := c.Active()
	if name := strings.TrimSpace(getText(a.pxName)); name != p.Name {
		if err := c.RenameProfile(p.Name, name); err != nil {
			msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
			return
		}
		p = c.Active()
	}
	switch comboSel(a.pxUpType) {
	case 1:
		p.Upstream.Type = "http"
	case 2:
		p.Upstream.Type = "socks5"
	default:
		p.Upstream.Type = ""
	}
	p.Upstream.Address = strings.TrimSpace(getText(a.pxUpAddr))
	p.Upstream.Username = getText(a.pxUser)
	p.Upstream.Password = getText(a.pxPass)
	if i := comboSel(a.pxBind); i > 0 && i < len(a.bindNames) {
		p.BindAdapter = a.bindNames[i]
	} else {
		p.BindAdapter = ""
	}
	p.KillSwitch.Enabled = checked(a.pxKS)
	if i := comboSel(a.pxKSAdapter); i >= 0 && i < len(a.ksNames) {
		p.KillSwitch.Adapter = a.ksNames[i]
	}
	p.DenyDirect = !checked(a.pxDirect)
	p.Guard = config.Guard{AllowedPorts: strings.TrimSpace(getText(a.pxPorts)), BlockLAN: checked(a.pxBlockLAN)}
	p.Learning = checked(a.pxLearn)
	if a.tplPolicy != "" {
		p.DefaultPolicy = a.tplPolicy
		a.tplPolicy = ""
	}
	if err := p.Guard.Validate(); err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		return
	}
	p.LogMode = []string{"", "blocked", "off"}[max(comboSel(a.pxLogMode), 0)]
	switch d := comboSel(a.pxDnsMode); {
	case d <= 0:
		p.DNS = config.DNSConfig{}
	case d <= len(dns.Presets):
		p.DNS = config.DNSConfig{Mode: "doh", Preset: dns.Presets[d-1].ID, AllowFallback: checked(a.pxDnsFallback)}
	default:
		p.DNS = config.DNSConfig{Mode: "doh", URL: strings.TrimSpace(getText(a.pxDnsURL)), AllowFallback: checked(a.pxDnsFallback)}
	}
	c.AllowLAN = checked(a.pxLAN)
	c.Logging.Enabled = checked(a.pxLog)
	fmt.Sscan(getText(a.pxRet), &c.Logging.RetentionDays)
	if c.Logging.RetentionDays <= 0 {
		c.Logging.RetentionDays = 7
	}
	c.Logging.OmitHosts = checked(a.pxOmit)
	if on := checked(a.pxWinStart); func() bool { _, cur := winapi.Autostart(); return cur != on }() {
		if err := winapi.SetAutostart(on); err != nil {
			msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		}
	}
	nc := config.NotifyCats{Info: checked(a.pxNCat[0]), Blocked: checked(a.pxNCat[1]), Security: checked(a.pxNCat[2]), Critical: checked(a.pxNCat[3])}
	if !nc.Critical && c.UI.Categories().Critical {
		// Critical warnings are on by default; turning them off is allowed,
		// but only knowingly. The dashboard keeps showing them either way.
		if msgBox(a.hwnd, i18n.T("notify.critoff.confirm"), version.Name, MB_YESNO|MB_ICONINFO) != IDYES {
			nc.Critical = true
			setChecked(a.pxNCat[3], true)
		}
	}
	c.UI.NotifyCats = &nc
	// Keep the legacy level roughly in step for older versions.
	switch {
	case nc.Info && nc.Blocked && nc.Security:
		c.UI.NotifyLevel = config.NotifyAll
	case nc.Security:
		c.UI.NotifyLevel = config.NotifyImportant
	default:
		c.UI.NotifyLevel = config.NotifyOff
	}
	c.UI.Notifications = nc.Blocked
	c.UI.MinimizeToTray = checked(a.pxTray)
	c.UI.StartProxy = checked(a.pxAuto)
	c.UI.CheckUpdates = checked(a.pxUpdate)
	oldTheme, oldLang := c.UI.Theme, c.UI.Language
	c.UI.Theme = []string{"dark", "light"}[max(comboSel(a.pxTheme), 0)]
	c.UI.Language = []string{"", "en", "da"}[max(comboSel(a.pxLang), 0)]

	if err := a.d.Store.Update(c); err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		return
	}
	a.cfg = a.d.Store.Get()
	a.applyRuntime()
	if c.UI.Theme != oldTheme {
		a.applyTheme()
	}
	msg := i18n.T("saved")
	if c.UI.Language != oldLang {
		msg += " " + i18n.T("restartlang")
	}
	setText(a.pxSaved, msg)
	a.loadProxyPage()
}

// applyGuardTemplate fills the guard controls from a template; the user
// still confirms with "Apply".
func (a *App) applyGuardTemplate(name string) {
	t, ok := config.TemplateFor(name)
	if !ok {
		return
	}
	if name == config.TemplateLockdown &&
		msgBox(a.hwnd, i18n.T("guard.tpl.lockdown.confirm"), version.Name, MB_YESNO|MB_ICONWARNING) != IDYES {
		return
	}
	setText(a.pxPorts, t.Guard.AllowedPorts)
	setChecked(a.pxBlockLAN, t.Guard.BlockLAN)
	setChecked(a.pxLearn, t.Learning)
	a.tplPolicy = t.Policy
	setText(a.pxSaved, i18n.T("guard.tpl.filled"))
}

func (a *App) switchProfile() {
	i := comboSel(a.pxProfile)
	if i < 0 || i >= len(a.cfg.Profiles) {
		return
	}
	a.cfg.ActiveProfile = a.cfg.Profiles[i].Name
	if a.save() {
		a.loadProxyPage()
		a.refreshRules()
		setText(a.pxSaved, i18n.T("saved"))
	}
}

func (a *App) newProfile() {
	name := a.cfg.Active().Name
	n := 1
	for a.cfg.Profile(name) != nil {
		n++
		name = fmt.Sprintf("%s %d", i18n.T("newprofile.name"), n)
	}
	a.cfg.Profiles = append(a.cfg.Profiles, config.Profile{Name: name, DefaultPolicy: rules.Allow, Rules: []rules.Rule{}})
	a.cfg.ActiveProfile = name
	if a.save() {
		a.loadProxyPage()
		a.refreshRules()
	}
}

func (a *App) duplicateProfile() {
	name, err := a.cfg.CloneProfile(a.cfg.ActiveProfile)
	if err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		return
	}
	a.cfg.ActiveProfile = name
	if a.save() {
		a.loadProxyPage()
		a.refreshRules()
	}
}

func (a *App) deleteProfile() {
	name := a.cfg.ActiveProfile
	if users := a.cfg.ProfileInUse(name); len(users) > 0 {
		msgBox(a.hwnd, fmt.Sprintf(i18n.T("profile.inuse"), name, strings.Join(users, ", ")), version.Name, MB_ICONINFO)
		return
	}
	if msgBox(a.hwnd, i18n.T("confirm.delprofile")+"\n\n"+name, version.Name, MB_YESNO|MB_ICONWARNING) != IDYES {
		return
	}
	if err := a.cfg.DeleteProfile(name); err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		return
	}
	if a.save() {
		a.loadProxyPage()
		a.refreshRules()
	}
}

// ---------------------------------------------------------------- logs

func (a *App) searchLogs() {
	if !a.cfg.Logging.Enabled {
		if _, err := os.Stat(a.d.LogDir); errors.Is(err, os.ErrNotExist) {
			setText(a.logOut, i18n.T("logs.disabled"))
			return
		}
	}
	lines := monitor.SearchLogs(a.d.LogDir, strings.TrimSpace(getText(a.logSearch)), 2000)
	if len(lines) == 0 {
		setText(a.logOut, "—")
		return
	}
	setText(a.logOut, strings.Join(lines, "\r\n"))
}

// ---------------------------------------------------------------- periodic

func (a *App) tick() {
	a.ticks++
	T := i18n.T
	st := a.d.Mon.Stats()
	a.statuses = a.d.Gateway.Statuses()
	addrs := a.d.Gateway.Addrs()

	enabled, running, failed := 0, 0, 0
	var tripped, armed []string
	for _, e := range a.statuses {
		if e.Enabled {
			enabled++
		}
		if e.Running {
			running++
		}
		if e.Err != "" {
			failed++
		}
		if e.KillSwitch {
			if e.Tripped {
				tripped = append(tripped, e.Name)
			} else {
				armed = append(armed, e.Name)
			}
		}
	}
	wanted := a.d.Gateway.Wanted()
	switch {
	case !a.loadingDone():
		if a.cfg.UI.StartProxy != a.startAfterLoad {
			setText(a.hdrProxy, "● "+T("status.loadingStart"))
		} else {
			setText(a.hdrProxy, "● "+T("status.loading"))
		}
		a.roles[a.hdrProxy] = roleAccent
	case running == 0:
		setText(a.hdrProxy, "● "+T("status.stopped"))
		a.roles[a.hdrProxy] = roleBad
	case running < enabled:
		setText(a.hdrProxy, fmt.Sprintf("● "+T("status.partial"), running, enabled))
		a.roles[a.hdrProxy] = roleAccent
	default:
		setText(a.hdrProxy, fmt.Sprintf("● "+T("status.runningN"), running))
		a.roles[a.hdrProxy] = roleGood
	}
	if wanted {
		setText(a.btnToggle, T("btn.stopall"))
		setText(a.dashStart, T("btn.stopall"))
	} else {
		setText(a.btnToggle, T("btn.startall"))
		setText(a.dashStart, T("btn.startall"))
	}
	a.killSwitchNotices()
	switch {
	case len(tripped) > 0:
		setText(a.hdrKS, T("status.ks.tripped")+": "+strings.Join(tripped, ", "))
		a.roles[a.hdrKS] = roleBad
	case len(armed) > 0:
		setText(a.hdrKS, T("status.ks.armed")+": "+strings.Join(armed, ", "))
		a.roles[a.hdrKS] = roleGood
	default:
		setText(a.hdrKS, T("status.ks.off"))
		a.roles[a.hdrKS] = roleMuted
	}
	setText(a.hdrRoute, T("hdr.editing")+" "+a.cfg.ActiveProfile)
	for _, h := range []HWND{a.hdrProxy, a.hdrKS, a.btnToggle, a.dashStart} {
		pInvalidateRect.Call(h, 0, 1)
	}

	if a.ticks%3 == 1 && (a.page == pgDash || (a.page == pgSys && checked(a.sysAuto))) {
		a.refreshSys(true)
	}

	if a.page == pgDash {
		var eps []string
		for _, e := range a.statuses {
			if e.Running {
				eps = append(eps, e.Listen+" ("+e.Name+")")
			}
		}
		epText := "—"
		if len(eps) > 0 {
			epText = strings.Join(eps, ", ")
		}
		epStatus := fmt.Sprintf(T("dash.epstatus.v"), running, len(a.statuses))
		if failed > 0 {
			epStatus += fmt.Sprintf(" · "+T("dash.epstatus.err"), failed)
		}
		var vpns []string
		ads, _ := netinfo.List()
		for _, ad := range ads {
			if ad.LikelyVPN && ad.Up {
				vpns = append(vpns, ad.Name)
			}
		}
		vpn := "—"
		if len(vpns) > 0 {
			vpn = strings.Join(vpns, ", ")
		}
		vals := []string{epText, epStatus, fmt.Sprint(len(a.cfg.Profiles)), fmt.Sprint(st.Active),
			fmt.Sprintf("%d / %d / %d / %d", st.Total, st.Allowed, st.Blocked, st.Failed),
			humanBytes(st.Up) + " / " + humanBytes(st.Down), vpn, fmt.Sprint(a.bypassCount), a.lastEvent}
		for i, v := range vals {
			setText(a.dashVals[i], v)
		}
		if rt := a.routesText(); rt != a.lastRoutes {
			lines := strings.Count(rt, "\n") + 1
			relayout := lines != strings.Count(a.lastRoutes, "\n")+1
			a.lastRoutes = rt
			setText(a.dashRoutes, strings.ReplaceAll(rt, "\n", "\r\n"))
			if relayout {
				a.layout()
			}
		}
		if failed > 0 {
			a.roles[a.dashVals[1]] = roleBad
		} else {
			a.roles[a.dashVals[1]] = roleText
		}
		if a.bypassCount > 0 {
			a.roles[a.dashVals[7]] = roleBad
		} else {
			a.roles[a.dashVals[7]] = roleGood
		}
		pInvalidateRect.Call(a.dashVals[1], 0, 1)
		pInvalidateRect.Call(a.dashVals[7], 0, 1)
	}
	if a.page == pgEndpoints {
		a.refreshEndpoints(false)
	}
	if a.page == pgConn {
		a.refreshConns()
	}
	if a.page == pgRules && a.ticks%5 == 0 {
		pInvalidateRect.Call(a.rulesList.h, 0, 0) // hit counters
	}
	if a.ticks%60 == 0 {
		changed := false
		for i := range a.cfg.Profiles {
			p := &a.cfg.Profiles[i]
			if n := rules.PruneExpired(p.Rules, time.Now()); len(n) != len(p.Rules) {
				p.Rules = n
				changed = true
			}
		}
		if changed {
			a.save()
			a.refreshRules()
		}
	}

	a.pollLists()
	a.pollUpdate()
	a.pollCluck()
	a.pollAudit()
	if a.page == pgLearn {
		a.refreshLearn(false)
	}
	a.pollService()
	a.watchService()
	// Background observation of locked programs (stage E): every 5 s, so
	// the self-test can judge enforcement from real use, not a 3-s snapshot.
	if a.ticks%5 == 0 && a.svw.journal != nil {
		if b := a.svw.journal.Bindings(); len(b) > 0 {
			go lockObserver.sample(b)
		}
	}
	if a.page == pgProtect && a.ticks%2 == 0 {
		a.refreshQuarantine()
		pInvalidateRect.Call(a.pp.hdList.h, 0, 0)
	}
	if a.page == pgLists && a.ticks%5 == 0 {
		pInvalidateRect.Call(a.lp.list.h, 0, 0)
	}

	// Events → notifications (each category on its own; repeats grouped).
	for _, e := range a.d.Mon.DrainEvents() {
		a.lastEvent = e.Time.Format("15:04:05") + "  " + e.Message
		switch e.Kind {
		case monitor.EventKillSwitch:
			// Shown once per state change by killSwitchNotices (localized,
			// with what to do); the raw event only goes to "last event".
		case monitor.EventBan:
			a.notify(notify.Security, "ban", T("ban.notify"), a.banEventText(e.Message), true)
		case monitor.EventLearn:
			a.notify(notify.Security, "learn", T("learn.notify"), e.Message, false)
		case monitor.EventBanWarn:
			a.notify(notify.Security, "banwarn", T("ban.warn.notify"), a.banEventText(e.Message), true)
		case monitor.EventMirror:
			a.notify(notify.Security, "mirror", T("mirror.notify"), e.Message, true)
		case monitor.EventError:
			a.notify(notify.Security, "error", version.Name, e.Message, true)
		case monitor.EventBlocked:
			// Connections refused because a kill switch is tripped are not
			// announced one by one – the single kill switch notice covers them.
			if !strings.Contains(e.Message, "(kill switch)") {
				a.notify(notify.Blocked, "blocked", T("notify.blocked"), e.Message, false)
			}
		}
	}
	if n, ok := a.notifier().Next(time.Now()); ok {
		a.balloon(n.Title, n.Text, n.Warn)
	}

	tip := version.Name + " – " + T("status.stopped")
	if running > 0 {
		tip = fmt.Sprintf("%s – %s\n%d active · %d blocked", version.Name, strings.Join(addrs, ", "), st.Active, st.Blocked)
	}
	a.setTrayTip(tip)
}

func humanBytes(n int64) string {
	const k = 1024
	switch {
	case n < k:
		return fmt.Sprintf("%d B", n)
	case n < k*k:
		return fmt.Sprintf("%.1f KB", float64(n)/k)
	case n < k*k*k:
		return fmt.Sprintf("%.1f MB", float64(n)/(k*k))
	}
	return fmt.Sprintf("%.2f GB", float64(n)/(k*k*k))
}

func fmtDur(d time.Duration) string {
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
}

func reportPanic(r any) {
	buf := make([]byte, 16<<10)
	n := runtime.Stack(buf, false)
	msg := fmt.Sprintf("%s %s\npanic: %v\n\n%s", time.Now().Format(time.RFC3339), version.Version, r, buf[:n])
	dir := config.Dir()
	os.MkdirAll(dir, 0o700)
	if f, err := os.OpenFile(dir+string(os.PathSeparator)+"crash.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		f.WriteString(msg + "\n")
		f.Close()
	}
}

var _ = winapi.ProcessName

// killSwitchNotices shows ONE clear message when an endpoint's kill switch
// starts or stops blocking (also right after start-up if it is already
// blocking), keeps a persistent line on the dashboard and in the tray
// tooltip, and never repeats per connection.
func (a *App) killSwitchNotices() {
	T := i18n.T
	if a.ksSeen == nil {
		a.ksSeen = map[string]bool{}
	}
	var lines []string
	for _, e := range a.statuses {
		if !e.KillSwitch || !e.Running {
			delete(a.ksSeen, e.ID)
			continue
		}
		adapter := e.KSAdapter
		if adapter == "" {
			adapter = "VPN"
		}
		prev, known := a.ksSeen[e.ID]
		a.ksSeen[e.ID] = e.Tripped
		if e.Tripped {
			lines = append(lines, fmt.Sprintf(T("ks.line"), e.Listen, e.Name, adapter))
		}
		switch {
		case e.Tripped && (!known || !prev):
			a.notify(notify.Critical, "ks:"+e.ID, fmt.Sprintf(T("ks.title.block"), e.Listen), fmt.Sprintf(T("ks.body.block"), adapter, e.Name), true)
		case !e.Tripped && known && prev:
			a.notify(notify.Security, "ksok:"+e.ID, fmt.Sprintf(T("ks.title.ok"), e.Listen), fmt.Sprintf(T("ks.body.ok"), adapter), false)
		}
	}
	// Endpoints kept closed (e.g. a required blocklist failed to load):
	// one persistent line each, and one notice per new error.
	if a.errSeen == nil {
		a.errSeen = map[string]string{}
	}
	for _, e := range a.statuses {
		if e.Err == "" || !e.Enabled || !a.d.Gateway.Wanted() {
			delete(a.errSeen, e.ID)
			continue
		}
		lines = append(lines, fmt.Sprintf(T("ep.closed"), e.Name, e.Err))
		if a.errSeen[e.ID] != e.Err {
			a.notify(notify.Critical, "ep:"+e.ID, fmt.Sprintf(T("ep.closed.title"), e.Name), e.Err, true)
		}
		a.errSeen[e.ID] = e.Err
	}
	lines = append(lines, a.watchLines()...)
	// Bound programs whose endpoint is not running have no network access
	// (fail-closed, no fallback) – say so once, and keep the line.
	bl := a.bindingLines()
	seen := map[string]bool{}
	for _, l := range bl {
		seen[l] = true
		if !a.bindSeen[l] {
			a.notify(notify.Critical, "bind:"+l, T("bind.down.title"), l, true)
		}
	}
	a.bindSeen = seen
	lines = append(lines, bl...)
	rows := 0
	if len(lines) > 0 {
		setText(a.dashAlert, fmt.Sprintf(T("dash.crit"), len(lines))+"\n⚠ "+strings.Join(lines, "\n⚠ "))
		a.setTrayTip(fmt.Sprintf(T("crit.tray"), version.Name, len(lines)))
		rows = 1
		for _, l := range lines {
			rows += 1 + len([]rune(l))/120 // long lines wrap
		}
	} else {
		setText(a.dashAlert, "")
		a.setTrayTip(version.Name)
	}
	ack, rest := a.watchAckable(), len(a.svw.restore) > 0
	if rows != a.alertRows || ack != a.ackShown || rest != a.restoreShown {
		a.alertRows, a.ackShown, a.restoreShown = rows, ack, rest
		if a.page == pgDash {
			show(a.dashAck, ack)
			show(a.dashRestore, rest)
			show(a.dashForget, rest)
			a.layout()
		}
	}
}

// startLoading reads the selected blocklists from disk in the background
// (large lists can take seconds right after boot, e.g. while antivirus scans
// them). Endpoints are started only afterwards, so traffic never passes
// without the lists the profile asks for.
func (a *App) startLoading() {
	a.loading = make(chan struct{})
	ids := map[string]bool{}
	for _, p := range a.cfg.Profiles {
		for _, id := range p.Lists {
			ids[id] = true
		}
	}
	lists := a.d.Lists
	go func() {
		defer close(a.loading)
		if lists == nil {
			return
		}
		for id := range ids {
			lists.Get(id) // cached by the manager
		}
	}()
}

// loadingDone applies the configuration once loading has finished (called
// from tick). It returns false while still loading.
func (a *App) loadingDone() bool {
	if a.loading == nil {
		return true
	}
	select {
	case <-a.loading:
		a.loading = nil
		// Respect a manual start during loading.
		a.d.Gateway.Apply(a.cfg, a.cfg.UI.StartProxy != a.startAfterLoad)
		a.startAfterLoad = false
		return true
	default:
		return false
	}
}
