//go:build windows

package winapi

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// Start with Windows: a per-user entry under
// HKCU\Software\Microsoft\Windows\CurrentVersion\Run (no admin rights, no
// service, removable at any time; also visible in Task Manager → Startup).

const (
	runKey      = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValue    = "CLUCKIFY"
	TrayArg     = "--tray"
	hkcu        = 0x80000001
	keySetValue = 0x0002
	keyQuery    = 0x0001
	regSZ       = 1
)

var (
	advapi32          = syscall.NewLazyDLL("advapi32.dll")
	pRegCreateKeyExW  = advapi32.NewProc("RegCreateKeyExW")
	pRegSetValueExW   = advapi32.NewProc("RegSetValueExW")
	pRegDeleteValueW  = advapi32.NewProc("RegDeleteValueW")
	pRegQueryValueExW = advapi32.NewProc("RegQueryValueExW")
	pRegCloseKey      = advapi32.NewProc("RegCloseKey")
)

func openRun(access uint32) (uintptr, error) {
	var h uintptr
	k, _ := syscall.UTF16PtrFromString(runKey)
	r, _, _ := pRegCreateKeyExW.Call(hkcu, uintptr(unsafe.Pointer(k)), 0, 0, 0, uintptr(access), 0, uintptr(unsafe.Pointer(&h)), 0)
	if r != 0 {
		return 0, syscall.Errno(r)
	}
	return h, nil
}

func autostartCommand() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return `"` + filepath.Clean(exe) + `" ` + TrayArg, nil
}

// Autostart reports whether CLUCKIFY starts with Windows, and whether the
// entry points at this copy of Cluckify.exe (a portable copy may have moved).
func Autostart() (enabled, thisCopy bool) {
	h, err := openRun(keyQuery)
	if err != nil {
		return false, false
	}
	defer pRegCloseKey.Call(h)
	name, _ := syscall.UTF16PtrFromString(runValue)
	buf := make([]uint16, 1024)
	size := uint32(len(buf) * 2)
	var typ uint32
	r, _, _ := pRegQueryValueExW.Call(h, uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		return false, false
	}
	want, err := autostartCommand()
	return true, err == nil && strings.EqualFold(syscall.UTF16ToString(buf), want)
}

// SetAutostart adds or removes the entry for this copy of Cluckify.exe.
func SetAutostart(on bool) error {
	h, err := openRun(keySetValue)
	if err != nil {
		return err
	}
	defer pRegCloseKey.Call(h)
	name, _ := syscall.UTF16PtrFromString(runValue)
	if !on {
		r, _, _ := pRegDeleteValueW.Call(h, uintptr(unsafe.Pointer(name)))
		if r != 0 && syscall.Errno(r) != syscall.ERROR_FILE_NOT_FOUND {
			return syscall.Errno(r)
		}
		return nil
	}
	cmd, err := autostartCommand()
	if err != nil {
		return err
	}
	data, _ := syscall.UTF16FromString(cmd)
	r, _, _ := pRegSetValueExW.Call(h, uintptr(unsafe.Pointer(name)), 0, regSZ, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)*2))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// StartedInTray reports whether this process was started by the autostart
// entry (start hidden in the notification area).
func StartedInTray() bool {
	for _, a := range os.Args[1:] {
		if strings.EqualFold(a, TrayArg) {
			return true
		}
	}
	return false
}
