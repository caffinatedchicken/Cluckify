//go:build !windows

package canary

import "time"

// LockJournal is a no-op outside Windows (the service exists on Windows only).
func LockJournal(string, time.Duration) (func(), error) { return func() {}, nil }
