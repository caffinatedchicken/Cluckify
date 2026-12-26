//go:build windows

package gui

// Minimal Win32 bindings using only the Go standard library.

import (
	"strings"
	"syscall"
	"unsafe"
)

type (
	HWND     = uintptr
	HANDLE   = uintptr
	HBRUSH   = uintptr
	HFONT    = uintptr
	HDC      = uintptr
	HMENU    = uintptr
	HICON    = uintptr
	COLORREF = uint32
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	comctl32 = syscall.NewLazyDLL("comctl32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	comdlg32 = syscall.NewLazyDLL("comdlg32.dll")
	uxtheme  = syscall.NewLazyDLL("uxtheme.dll")
	dwmapi   = syscall.NewLazyDLL("dwmapi.dll")
	ntdll    = syscall.NewLazyDLL("ntdll.dll")

	pRegisterClassExW       = user32.NewProc("RegisterClassExW")
	pCreateWindowExW        = user32.NewProc("CreateWindowExW")
	pDefWindowProcW         = user32.NewProc("DefWindowProcW")
	pGetMessageW            = user32.NewProc("GetMessageW")
	pTranslateMessage       = user32.NewProc("TranslateMessage")
	pDispatchMessageW       = user32.NewProc("DispatchMessageW")
	pIsDialogMessageW       = user32.NewProc("IsDialogMessageW")
	pPostQuitMessage        = user32.NewProc("PostQuitMessage")
	pPostMessageW           = user32.NewProc("PostMessageW")
	pShowWindow             = user32.NewProc("ShowWindow")
	pUpdateWindow           = user32.NewProc("UpdateWindow")
	pMoveWindow             = user32.NewProc("MoveWindow")
	pSetWindowTextW         = user32.NewProc("SetWindowTextW")
	pGetWindowTextW         = user32.NewProc("GetWindowTextW")
	pGetWindowTextLengthW   = user32.NewProc("GetWindowTextLengthW")
	pSendMessageW           = user32.NewProc("SendMessageW")
	pDestroyWindow          = user32.NewProc("DestroyWindow")
	pLoadCursorW            = user32.NewProc("LoadCursorW")
	pLoadImageW             = user32.NewProc("LoadImageW")
	pSetTimer               = user32.NewProc("SetTimer")
	pMessageBoxW            = user32.NewProc("MessageBoxW")
	pCreatePopupMenu        = user32.NewProc("CreatePopupMenu")
	pAppendMenuW            = user32.NewProc("AppendMenuW")
	pTrackPopupMenu         = user32.NewProc("TrackPopupMenu")
	pDestroyMenu            = user32.NewProc("DestroyMenu")
	pSetForegroundWindow    = user32.NewProc("SetForegroundWindow")
	pGetCursorPos           = user32.NewProc("GetCursorPos")
	pGetClientRect          = user32.NewProc("GetClientRect")
	pFillRect               = user32.NewProc("FillRect")
	pDrawTextW              = user32.NewProc("DrawTextW")
	pInvalidateRect         = user32.NewProc("InvalidateRect")
	pRedrawWindow           = user32.NewProc("RedrawWindow")
	pIsWindowVisible        = user32.NewProc("IsWindowVisible")
	pEnableWindow           = user32.NewProc("EnableWindow")
	pGetDC                  = user32.NewProc("GetDC")
	pReleaseDC              = user32.NewProc("ReleaseDC")
	pFindWindowW            = user32.NewProc("FindWindowW")
	pRegisterWindowMessageW = user32.NewProc("RegisterWindowMessageW")
	pOpenClipboard          = user32.NewProc("OpenClipboard")
	pEmptyClipboard         = user32.NewProc("EmptyClipboard")
	pSetClipboardData       = user32.NewProc("SetClipboardData")
	pCloseClipboard         = user32.NewProc("CloseClipboard")
	pIsIconic               = user32.NewProc("IsIconic")
	pBeginPaint             = user32.NewProc("BeginPaint")
	pEndPaint               = user32.NewProc("EndPaint")

	pCreateFontW      = gdi32.NewProc("CreateFontW")
	pCreateSolidBrush = gdi32.NewProc("CreateSolidBrush")
	pDeleteObject     = gdi32.NewProc("DeleteObject")
	pSetTextColor     = gdi32.NewProc("SetTextColor")
	pSetBkColor       = gdi32.NewProc("SetBkColor")
	pSetBkMode        = gdi32.NewProc("SetBkMode")
	pSelectObject     = gdi32.NewProc("SelectObject")
	pGetDeviceCaps    = gdi32.NewProc("GetDeviceCaps")

	pInitCommonControlsEx = comctl32.NewProc("InitCommonControlsEx")

	pGetModuleHandleW         = kernel32.NewProc("GetModuleHandleW")
	pCreateMutexW             = kernel32.NewProc("CreateMutexW")
	pGlobalAlloc              = kernel32.NewProc("GlobalAlloc")
	pGlobalLock               = kernel32.NewProc("GlobalLock")
	pGlobalUnlock             = kernel32.NewProc("GlobalUnlock")
	pGetUserDefaultUILanguage = kernel32.NewProc("GetUserDefaultUILanguage")

	pShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")
	pShellExecuteW    = shell32.NewProc("ShellExecuteW")

	pGetOpenFileNameW = comdlg32.NewProc("GetOpenFileNameW")
	pGetSaveFileNameW = comdlg32.NewProc("GetSaveFileNameW")

	pSetWindowTheme        = uxtheme.NewProc("SetWindowTheme")
	pDwmSetWindowAttribute = dwmapi.NewProc("DwmSetWindowAttribute")
	pRtlGetVersion         = ntdll.NewProc("RtlGetVersion")
)

const (
	WS_OVERLAPPEDWINDOW = 0x00CF0000
	WS_CHILD            = 0x40000000
	WS_VISIBLE          = 0x10000000
	WS_TABSTOP          = 0x00010000
	WS_BORDER           = 0x00800000
	WS_VSCROLL          = 0x00200000
	WS_HSCROLL          = 0x00100000
	WS_CLIPCHILDREN     = 0x02000000
	WS_GROUP            = 0x00020000
	WS_EX_CONTROLPARENT = 0x00010000

	WM_CREATE          = 0x0001
	WM_DESTROY         = 0x0002
	WM_SIZE            = 0x0005
	WM_PAINT           = 0x000F
	WM_CLOSE           = 0x0010
	WM_ERASEBKGND      = 0x0014
	WM_GETMINMAXINFO   = 0x0024
	WM_SETFONT         = 0x0030
	WM_NOTIFY          = 0x004E
	WM_COMMAND         = 0x0111
	WM_TIMER           = 0x0113
	WM_CTLCOLOREDIT    = 0x0133
	WM_CTLCOLORLISTBOX = 0x0134
	WM_CTLCOLORBTN     = 0x0135
	WM_CTLCOLORSTATIC  = 0x0138
	WM_DRAWITEM        = 0x002B
	WM_SETREDRAW       = 0x000B
	WM_APP             = 0x8000
	WM_LBUTTONUP       = 0x0202
	WM_LBUTTONDBLCLK   = 0x0203
	WM_RBUTTONUP       = 0x0205
	WM_NULL            = 0x0000

	SW_HIDE       = 0
	SW_SHOW       = 5
	SW_RESTORE    = 9
	SW_SHOWNORMAL = 1

	BS_PUSHBUTTON   = 0x0
	BS_AUTOCHECKBOX = 0x3
	BS_OWNERDRAW    = 0xB
	BM_GETCHECK     = 0x00F0
	BM_SETCHECK     = 0x00F1
	BN_CLICKED      = 0

	ES_AUTOHSCROLL  = 0x0080
	ES_MULTILINE    = 0x0004
	ES_READONLY     = 0x0800
	ES_PASSWORD     = 0x0020
	ES_AUTOVSCROLL  = 0x0040
	ES_NUMBER       = 0x2000
	EN_CHANGE       = 0x0300
	EM_SETLIMITTEXT = 0x00C5

	SS_LEFT        = 0x0
	SS_NOPREFIX    = 0x80
	SS_ENDELLIPSIS = 0x4000

	CBS_DROPDOWNLIST = 0x0003
	CB_ADDSTRING     = 0x0143
	CB_GETCURSEL     = 0x0147
	CB_SETCURSEL     = 0x014E
	CB_RESETCONTENT  = 0x014B
	CBN_SELCHANGE    = 1

	LVS_REPORT                   = 0x0001
	LVS_SINGLESEL                = 0x0004
	LVS_SHOWSELALWAYS            = 0x0008
	LVS_OWNERDATA                = 0x1000
	LVS_EX_FULLROWSELECT         = 0x20
	LVS_EX_DOUBLEBUFFER          = 0x10000
	LVM_FIRST                    = 0x1000
	LVM_SETBKCOLOR               = LVM_FIRST + 1
	LVM_SETTEXTCOLOR             = LVM_FIRST + 36
	LVM_SETTEXTBKCOLOR           = LVM_FIRST + 38
	LVM_GETNEXTITEM              = LVM_FIRST + 12
	LVM_ENSUREVISIBLE            = LVM_FIRST + 19
	LVM_SETITEMSTATE             = LVM_FIRST + 43
	LVM_SETITEMCOUNT             = LVM_FIRST + 47
	LVM_GETHEADER                = LVM_FIRST + 31
	LVM_SETEXTENDEDLISTVIEWSTYLE = LVM_FIRST + 54
	LVM_INSERTCOLUMNW            = LVM_FIRST + 97
	LVM_SETCOLUMNWIDTH           = LVM_FIRST + 30
	LVNI_SELECTED                = 0x0002
	LVIS_SELECTED                = 0x0002
	LVIS_FOCUSED                 = 0x0001
	LVCF_FMT                     = 0x1
	LVCF_WIDTH                   = 0x2
	LVCF_TEXT                    = 0x4
	LVSICF_NOSCROLL              = 0x2
	LVIF_TEXT                    = 0x1

	NM_DBLCLK        = ^uintptr(2)   // -3
	NM_CUSTOMDRAW    = ^uintptr(11)  // -12
	LVN_ITEMCHANGED  = ^uintptr(100) // -101
	LVN_GETDISPINFOW = ^uintptr(176) // -177

	CDDS_PREPAINT       = 0x1
	CDDS_ITEMPREPAINT   = 0x10001
	CDRF_DODEFAULT      = 0x0
	CDRF_NEWFONT        = 0x2
	CDRF_NOTIFYITEMDRAW = 0x20

	ODS_SELECTED = 0x1
	ODS_FOCUS    = 0x10
	ODS_DISABLED = 0x4

	DT_CENTER       = 0x1
	DT_VCENTER      = 0x4
	DT_SINGLELINE   = 0x20
	DT_LEFT         = 0x0
	DT_END_ELLIPSIS = 0x8000
	DT_NOPREFIX     = 0x800

	TRANSPARENT = 1
	OPAQUE      = 2

	MB_OK          = 0x0
	MB_OKCANCEL    = 0x1
	MB_YESNO       = 0x4
	MB_ICONERROR   = 0x10
	MB_ICONWARNING = 0x30
	MB_ICONINFO    = 0x40
	IDYES          = 6
	IDOK           = 1

	MF_STRING       = 0x0
	MF_SEPARATOR    = 0x800
	MF_GRAYED       = 0x1
	TPM_RIGHTBUTTON = 0x2
	TPM_RETURNCMD   = 0x100

	NIM_ADD      = 0
	NIM_MODIFY   = 1
	NIM_DELETE   = 2
	NIF_MESSAGE  = 0x1
	NIF_ICON     = 0x2
	NIF_TIP      = 0x4
	NIF_INFO     = 0x10
	NIIF_INFO    = 0x1
	NIIF_WARNING = 0x2

	IMAGE_ICON     = 1
	LR_DEFAULTSIZE = 0x40
	IDC_ARROW      = 32512

	CF_UNICODETEXT = 13
	GMEM_MOVEABLE  = 0x2

	OFN_OVERWRITEPROMPT = 0x2
	OFN_FILEMUSTEXIST   = 0x1000
	OFN_PATHMUSTEXIST   = 0x800
	OFN_NOCHANGEDIR     = 0x8

	ERROR_ALREADY_EXISTS = 183
)

type POINT struct{ X, Y int32 }
type RECT struct{ Left, Top, Right, Bottom int32 }

type MSG struct {
	Hwnd    HWND
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      POINT
	_       uint32
}

type WNDCLASSEXW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     HANDLE
	HIcon         HICON
	HCursor       HANDLE
	HbrBackground HBRUSH
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       HICON
}

// nmCode reads NMHDR.code (a 32-bit UINT) and sign-extends for comparison
// with the negative notification constants.
func nmCode(lp uintptr) uintptr {
	c := *(*int32)(unsafe.Pointer(lp + 16))
	return uintptr(int64(c))
}

func nmFrom(lp uintptr) HWND { return *(*HWND)(unsafe.Pointer(lp)) }

type LVITEMW struct {
	Mask       uint32
	IItem      int32
	ISubItem   int32
	State      uint32
	StateMask  uint32
	PszText    *uint16
	CchTextMax int32
	IImage     int32
	LParam     uintptr
	IIndent    int32
	IGroupId   int32
	CColumns   uint32
	PuColumns  uintptr
	PiColFmt   uintptr
	IGroup     int32
}

type NMLVDISPINFOW struct {
	Hdr struct {
		HwndFrom HWND
		IdFrom   uintptr
		Code     int32
	}
	Item LVITEMW
}

type NMLISTVIEW struct {
	Hdr struct {
		HwndFrom HWND
		IdFrom   uintptr
		Code     int32
	}
	IItem     int32
	ISubItem  int32
	UNewState uint32
	UOldState uint32
	UChanged  uint32
	PtAction  POINT
	LParam    uintptr
}

type NMLVCUSTOMDRAW struct {
	Hdr struct {
		HwndFrom HWND
		IdFrom   uintptr
		Code     int32
	}
	DwDrawStage uint32
	Hdc         HDC
	Rc          RECT
	DwItemSpec  uintptr
	UItemState  uint32
	LItemlParam uintptr
	ClrText     COLORREF
	ClrTextBk   COLORREF
	ISubItem    int32
}

type LVCOLUMNW struct {
	Mask       uint32
	Fmt        int32
	Cx         int32
	PszText    *uint16
	CchTextMax int32
	ISubItem   int32
	IImage     int32
	IOrder     int32
	CxMin      int32
	CxDefault  int32
	CxIdeal    int32
}

type DRAWITEMSTRUCT struct {
	CtlType    uint32
	CtlID      uint32
	ItemID     uint32
	ItemAction uint32
	ItemState  uint32
	HwndItem   HWND
	HDC        HDC
	RcItem     RECT
	ItemData   uintptr
}

type NOTIFYICONDATAW struct {
	CbSize           uint32
	HWnd             HWND
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            HICON
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         [16]byte
	HBalloonIcon     HICON
}

type OPENFILENAMEW struct {
	LStructSize       uint32
	HwndOwner         HWND
	HInstance         HANDLE
	LpstrFilter       *uint16
	LpstrCustomFilter *uint16
	NMaxCustFilter    uint32
	NFilterIndex      uint32
	LpstrFile         *uint16
	NMaxFile          uint32
	LpstrFileTitle    *uint16
	NMaxFileTitle     uint32
	LpstrInitialDir   *uint16
	LpstrTitle        *uint16
	Flags             uint32
	NFileOffset       uint16
	NFileExtension    uint16
	LpstrDefExt       *uint16
	LCustData         uintptr
	LpfnHook          uintptr
	LpTemplateName    *uint16
	PvReserved        uintptr
	DwReserved        uint32
	FlagsEx           uint32
}

type INITCOMMONCONTROLSEX struct {
	DwSize uint32
	DwICC  uint32
}

type PAINTSTRUCT struct {
	Hdc         HDC
	FErase      int32
	RcPaint     RECT
	FRestore    int32
	FIncUpdate  int32
	RgbReserved [32]byte
}

// u16 converts s to a NUL-terminated UTF-16 pointer, dropping embedded NULs.
func u16(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", ""))
	return p
}

func u16p(s string) uintptr { return uintptr(unsafe.Pointer(u16(s))) }

func send(h HWND, msg uint32, w, l uintptr) uintptr {
	r, _, _ := pSendMessageW.Call(h, uintptr(msg), w, l)
	return r
}

func setText(h HWND, s string) {
	// Avoid flicker: only update when changed.
	if getText(h) == s {
		return
	}
	pSetWindowTextW.Call(h, u16p(s))
}

func getText(h HWND) string {
	n, _, _ := pGetWindowTextLengthW.Call(h)
	buf := make([]uint16, n+1)
	pGetWindowTextW.Call(h, uintptr(unsafe.Pointer(&buf[0])), n+1)
	return syscall.UTF16ToString(buf)
}

// RedrawWindow flags.
const (
	RDW_INVALIDATE  = 0x0001
	RDW_ERASE       = 0x0004
	RDW_ALLCHILDREN = 0x0080
)

func move(h HWND, x, y, w, hh int) {
	pMoveWindow.Call(h, uintptr(x), uintptr(y), uintptr(max(w, 0)), uintptr(max(hh, 0)), 1)
}

func show(h HWND, v bool) {
	c := SW_HIDE
	if v {
		c = SW_SHOW
	}
	pShowWindow.Call(h, uintptr(c))
}

func enable(h HWND, v bool) {
	b := 0
	if v {
		b = 1
	}
	pEnableWindow.Call(h, uintptr(b))
}

func checked(h HWND) bool { return send(h, BM_GETCHECK, 0, 0) == 1 }

func setChecked(h HWND, v bool) {
	b := uintptr(0)
	if v {
		b = 1
	}
	send(h, BM_SETCHECK, b, 0)
}

func comboSel(h HWND) int { return int(int32(send(h, CB_GETCURSEL, 0, 0))) }

func comboSet(h HWND, items []string, sel int) {
	send(h, CB_RESETCONTENT, 0, 0)
	for _, s := range items {
		send(h, CB_ADDSTRING, 0, u16p(s))
	}
	if sel >= 0 {
		send(h, CB_SETCURSEL, uintptr(sel), 0)
	}
}

func rgb(r, g, b byte) COLORREF { return COLORREF(r) | COLORREF(g)<<8 | COLORREF(b)<<16 }

func setWindowTheme(h HWND, app string, ids *uint16) {
	var a uintptr
	if app != "" {
		a = u16p(app)
	}
	pSetWindowTheme.Call(h, a, uintptr(unsafe.Pointer(ids)))
}

func winBuild() uint32 {
	type osv struct {
		Size, Major, Minor, Build, Platform uint32
		CSD                                 [128]uint16
	}
	v := osv{Size: uint32(unsafe.Sizeof(osv{}))}
	pRtlGetVersion.Call(uintptr(unsafe.Pointer(&v)))
	return v.Build
}

func msgBox(owner HWND, text, title string, flags uint32) int {
	r, _, _ := pMessageBoxW.Call(owner, u16p(text), u16p(title), uintptr(flags))
	return int(r)
}

func copyToClipboard(owner HWND, s string) bool {
	if r, _, _ := pOpenClipboard.Call(owner); r == 0 {
		return false
	}
	defer pCloseClipboard.Call()
	pEmptyClipboard.Call()
	u, _ := syscall.UTF16FromString(s)
	size := uintptr(len(u) * 2)
	h, _, _ := pGlobalAlloc.Call(GMEM_MOVEABLE, size)
	if h == 0 {
		return false
	}
	p, _, _ := pGlobalLock.Call(h)
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(p)), len(u)), u)
	pGlobalUnlock.Call(h)
	r, _, _ := pSetClipboardData.Call(CF_UNICODETEXT, h)
	return r != 0
}

func fileDialog(owner HWND, save bool, title, defName string) (string, bool) {
	return fileDialogFilter(owner, save, title, defName, "CLUCKIFY profile (*.json)\x00*.json\x00All files (*.*)\x00*.*\x00", "json")
}

func fileDialogFilter(owner HWND, save bool, title, defName, filterSpec, defExt string) (string, bool) {
	buf := make([]uint16, 1024)
	if defName != "" {
		d, _ := syscall.UTF16FromString(defName)
		copy(buf, d)
	}
	// The filter is a list of NUL-separated strings; syscall.UTF16FromString
	// rejects embedded NULs (returns nil), which made the dialog panic.
	filter := filterUTF16(filterSpec)
	ofn := OPENFILENAMEW{
		HwndOwner:   owner,
		LpstrFilter: &filter[0],
		LpstrFile:   &buf[0],
		NMaxFile:    uint32(len(buf)),
		LpstrTitle:  u16(title),
		LpstrDefExt: u16(defExt),
		Flags:       OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
	}
	ofn.LStructSize = uint32(unsafe.Sizeof(ofn))
	var r uintptr
	if save {
		ofn.Flags |= OFN_OVERWRITEPROMPT
		r, _, _ = pGetSaveFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	} else {
		ofn.Flags |= OFN_FILEMUSTEXIST
		r, _, _ = pGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	}
	if r == 0 {
		return "", false
	}
	return syscall.UTF16ToString(buf), true
}

func shellOpen(path string) {
	pShellExecuteW.Call(0, u16p("open"), u16p(path), 0, 0, SW_SHOWNORMAL)
}

func lowWord(x uintptr) uint32  { return uint32(x & 0xFFFF) }
func highWord(x uintptr) uint32 { return uint32((x >> 16) & 0xFFFF) }

var (
	pGetWindowLongPtrW = user32.NewProc("GetWindowLongPtrW")
	pSetWindowLongPtrW = user32.NewProc("SetWindowLongPtrW")
)

// setStyleBits adds window style bits to an existing control.
func setStyleBits(h HWND, bits uintptr) {
	const gwlStyle = ^uintptr(15) // GWL_STYLE = -16
	cur, _, _ := pGetWindowLongPtrW.Call(uintptr(h), gwlStyle)
	pSetWindowLongPtrW.Call(uintptr(h), gwlStyle, cur|bits)
}
