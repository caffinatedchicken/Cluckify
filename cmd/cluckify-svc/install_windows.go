//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/caffinatedchicken/Cluckify/internal/version"
	"golang.org/x/sys/windows/registry"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/caffinatedchicken/Cluckify/internal/wfpread"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// installDir is %ProgramFiles%\CLUCKIFY – writable by administrators only.
func installDir() (string, error) {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(pf, svcproto.InstallDirName), nil
}

// dataDir is %ProgramData%\CLUCKIFY – service log (and, from stage B, the
// state journal). SYSTEM/Administrators write, users read.
func dataDir() (string, error) {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(pd, svcproto.InstallDirName), nil
}

// protectDir creates dir and sets a protected DACL so that normal users can
// neither replace the privileged binaries nor change their data.
func protectDir(dir, sddl string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION,
		admins, nil, dacl, nil)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	// Verify the copy before it replaces anything.
	if err := sameContent(src, tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst) // MoveFileEx(REPLACE_EXISTING): atomic on the same volume
}

func sameContent(a, b string) error {
	sum := func(p string) (string, int64, error) {
		f, err := os.Open(p)
		if err != nil {
			return "", 0, err
		}
		defer f.Close()
		h := sha256.New()
		n, err := io.Copy(h, f)
		return hex.EncodeToString(h.Sum(nil)), n, err
	}
	ha, na, err := sum(a)
	if err != nil {
		return err
	}
	hb, nb, err := sum(b)
	if err != nil {
		return err
	}
	if na == 0 {
		return fmt.Errorf("%s is empty – refusing to install it", a)
	}
	if ha != hb || na != nb {
		return fmt.Errorf("copy of %s does not match the original (size %d vs %d) – not installed", a, nb, na)
	}
	return nil
}

func install() error {
	if !elevated() {
		return errors.New("administrator rights are required: right-click → Run as administrator, or approve the UAC prompt")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err := installDir()
	if err != nil {
		return err
	}
	ddir, err := dataDir()
	if err != nil {
		return err
	}
	fmt.Println("CLUCKIFY service", version.Version, "– stage", svcproto.Stage)
	fmt.Println("Stage E: the service reads the Windows Filtering Platform, runs the canary tests, and can block")
	fmt.Println("programs YOU choose or lock them to one CLUCKIFY port (up to 4 in all), under Safe Recovery or")
	fmt.Println("Strict Lockdown. Nothing else is filtered.")
	if err := protectDir(dir, svcproto.InstallDirSDDL); err != nil {
		return fmt.Errorf("prepare %s: %w", dir, err)
	}
	if err := protectDir(ddir, svcproto.DataDirSDDL); err != nil {
		return fmt.Errorf("prepare %s: %w", ddir, err)
	}

	// A delete-at-next-boot left by an earlier uninstall would remove the
	// binaries we are about to install (seen on Windows 2026-12-18).
	clearPendingDeletes([]string{filepath.Join(dir, svcproto.ServiceExe), filepath.Join(dir, svcproto.RecoverExe)})

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager: %w", err)
	}
	defer m.Disconnect()
	// An existing service is stopped before its binary is replaced.
	if s, err := m.OpenService(svcproto.ServiceName); err == nil {
		stopAndWait(s)
		s.Close()
	}

	target := filepath.Join(dir, svcproto.ServiceExe)
	if !strings.EqualFold(filepath.Clean(self), filepath.Clean(target)) {
		if err := copyFile(self, target); err != nil {
			return fmt.Errorf("copy service binary: %w", err)
		}
	}
	// The emergency tool must be installed too: it is what works when
	// everything else has failed. Never skip it silently.
	recDst := filepath.Join(dir, svcproto.RecoverExe)
	if rec := filepath.Join(filepath.Dir(self), svcproto.RecoverExe); fileExists(rec) && strings.EqualFold(filepath.Clean(rec), filepath.Clean(recDst)) {
		// Installing from the install folder itself: the tool is already
		// in place (copying a file onto itself fails on Windows).
		os.Remove(recDst + ".new")
		fmt.Println("The emergency tool", svcproto.RecoverExe, "is already in place (installing from the install folder – make sure it is from the same release).")
	} else if fileExists(rec) {
		if err := copyFile(rec, recDst); err != nil {
			fmt.Println("WARNING: could not install", svcproto.RecoverExe+":", err)
		} else {
			fmt.Println("Installed the emergency tool", svcproto.RecoverExe)
		}
	} else {
		fmt.Println()
		fmt.Println("WARNING: " + svcproto.RecoverExe + " was not found next to " + filepath.Base(self) + " (" + filepath.Dir(self) + ").")
		fmt.Println("         The emergency recovery tool is NOT installed. Download it from the same release,")
		fmt.Println("         put it in that folder and install again.")
		fmt.Println()
	}
	fmt.Println("Installed to", dir, "(writable by administrators only)")

	cfg := mgr.Config{
		DisplayName:  svcproto.ServiceDisplayName,
		Description:  "CLUCKIFY privacy gateway – stage E: WFP status, canary tests, blocking of programs you choose and locking them to a CLUCKIFY port (Safe Recovery or Strict Lockdown).",
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		SidType:      windows.SERVICE_SID_TYPE_UNRESTRICTED,
		// The service reads and repairs WFP at start: start after the Base
		// Filtering Engine. (Strict Lockdown filters do not need the
		// service – BFE enforces them on its own.)
		Dependencies: []string{"BFE"},
	}
	s, err := m.OpenService(svcproto.ServiceName)
	if err == nil {
		old, _ := s.Config()
		cfg.ServiceType = old.ServiceType
		cfg.BinaryPathName = `"` + target + `"`
		if err := s.UpdateConfig(cfg); err != nil {
			s.Close()
			return fmt.Errorf("update service: %w", err)
		}
		fmt.Println("Updated the existing service.")
	} else {
		s, err = m.CreateService(svcproto.ServiceName, target, cfg)
		if err != nil {
			return fmt.Errorf("create service: %w", err)
		}
		fmt.Println("Registered service", svcproto.ServiceName, "(LocalSystem, automatic start).")
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return fmt.Errorf("start service: %w", err)
	}
	if err := waitState(s, svc.Running, 15*time.Second); err != nil {
		return err
	}
	fmt.Println("The service is running. Open CLUCKIFY → Service to see the WFP status and the canary tests.")
	return nil
}

func uninstall() error {
	if !elevated() {
		return errors.New("administrator rights are required: right-click → Run as administrator, or approve the UAC prompt")
	}
	// Safety: never leave CLUCKIFY objects orphaned (Strict Lockdown rules
	// would outlive the service). Refuse and say how to remove them.
	if raw, err := wfpread.Read(); err == nil {
		if n := raw.Summary().CluckifyObjects; n > 0 {
			return fmt.Errorf("%d CLUCKIFY WFP object(s) exist; remove them first with \"cluckify-svc canary remove\" (or %s --remove) – nothing was changed", n, svcproto.RecoverExe)
		}
		fmt.Println("Checked: no CLUCKIFY WFP objects exist. Third-party WFP objects are never touched.")
	} else {
		return fmt.Errorf("cannot verify WFP state (%v) – nothing was changed", err)
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager: %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(svcproto.ServiceName); err == nil {
		stopAndWait(s)
		if err := s.Delete(); err != nil {
			s.Close()
			return fmt.Errorf("delete service: %w", err)
		}
		s.Close()
		fmt.Println("Service removed.")
	} else {
		fmt.Println("Service was not installed.")
	}
	dir, err := installDir()
	if err != nil {
		return err
	}
	self, _ := os.Executable()
	for _, name := range []string{svcproto.ServiceExe, svcproto.RecoverExe} {
		p := filepath.Join(dir, name)
		if !fileExists(p) {
			continue
		}
		if strings.EqualFold(filepath.Clean(p), filepath.Clean(self)) {
			// A running program cannot delete itself, but it can be renamed.
			// Move it aside first and schedule only the renamed copy for
			// deletion at next boot, so a later install to this path is never
			// deleted by that boot.
			aside := fmt.Sprintf("%s.del-%d", p, os.Getpid())
			if err := os.Rename(p, aside); err != nil {
				fmt.Println("warning: could not move the running", name, "aside:", err, "– it stays in place (delete it after a restart)")
				continue
			}
			pp, _ := windows.UTF16PtrFromString(aside)
			windows.MoveFileEx(pp, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
			fmt.Println("Will be deleted at next restart:", aside)
			continue
		}
		if err := os.Remove(p); err != nil {
			fmt.Println("warning:", err)
		}
	}
	os.Remove(dir) // only if empty
	fmt.Println("Uninstalled. The log in %ProgramData%\\CLUCKIFY was kept.")
	return nil
}

func stopAndWait(s *mgr.Service) {
	st, err := s.Query()
	if err != nil || st.State == svc.Stopped {
		return
	}
	s.Control(svc.Stop)
	waitState(s, svc.Stopped, 15*time.Second)
}

func waitState(s *mgr.Service, want svc.State, d time.Duration) error {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("service did not reach state %d within %s", want, d)
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// clearPendingDeletes cancels delete-at-next-boot operations that target
// CLUCKIFY's own binaries (left by older uninstalls run from the install
// folder). Only those entries are removed from PendingFileRenameOperations;
// every other entry is kept exactly as it was.
func clearPendingDeletes(ours []string) {
	const path = `SYSTEM\CurrentControlSet\Control\Session Manager`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	ops, _, err := k.GetStringsValue("PendingFileRenameOperations")
	if err != nil {
		return // none pending
	}
	kept, dropped := dropPendingDeletes(ops, ours)
	if len(dropped) == 0 {
		return
	}
	if len(kept) == 0 {
		err = k.DeleteValue("PendingFileRenameOperations")
	} else {
		err = k.SetStringsValue("PendingFileRenameOperations", kept)
	}
	if err != nil {
		fmt.Println("WARNING: a pending delete-at-restart of CLUCKIFY's files could not be cancelled:", err)
		fmt.Println("         after the next restart, check that cluckify-svc.exe still exists and install again if not.")
		return
	}
	for _, d := range dropped {
		fmt.Println("Cancelled a pending delete-at-restart left by an earlier uninstall:", d)
	}
}
