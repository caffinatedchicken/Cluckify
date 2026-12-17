//go:build windows

package canary

import (
	"fmt"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// lockSDDL: only SYSTEM and Administrators may open the lock file, so a
// normal user cannot hold the lock to block the service or recovery.
const lockSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

// LockJournal takes the exclusive journal lock in dir, waiting up to wait.
// The service and cluckify-recover hold it for every read-modify-write of
// the journal, so neither can overwrite the other's decision.
func LockJournal(dir string, wait time.Duration) (unlock func(), err error) {
	sd, err := windows.SecurityDescriptorFromString(lockSDDL)
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, _ := windows.UTF16PtrFromString(filepath.Join(dir, "wfp-journal.lock"))
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		sa, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("open journal lock: %w", err)
	}
	deadline := time.Now().Add(wait)
	for {
		ol := new(windows.Overlapped)
		err = windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, ol)
		if err == nil {
			return func() {
				windows.UnlockFileEx(h, 0, 1, 0, new(windows.Overlapped))
				windows.CloseHandle(h)
			}, nil
		}
		if time.Now().After(deadline) {
			windows.CloseHandle(h)
			return nil, fmt.Errorf("journal is locked by another CLUCKIFY process (waited %s): %w", wait, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
