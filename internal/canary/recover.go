package canary

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// Store is where the journal lives. FileStore is the real implementation;
// tests use fakes to simulate write failures and interruptions.
type Store interface {
	Load() (*Journal, error) // missing journal = empty journal (ModeNone)
	Save(*Journal) error
	// Discard makes the journal absent (moved aside). An absent journal
	// means ModeNone, so the service cannot re-create Strict rules.
	Discard() error
}

// FileStore is the on-disk journal.
type FileStore struct{ Path string }

func (f FileStore) Load() (*Journal, error) { return LoadJournal(f.Path) }
func (f FileStore) Save(j *Journal) error   { return j.Save(f.Path) }
func (f FileStore) Discard() error {
	err := os.Rename(f.Path, f.Path+".unlocked")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// WFP is the part of WFP that recovery needs.
type WFP interface {
	Owned() (int, error)  // number of CLUCKIFY-owned objects
	Remove() (int, error) // remove all of them in one transaction (all or nothing)
}

// Recovery exit codes.
const (
	RecoverOK      = 0 // objects removed (or none), unlock recorded and verified
	RecoverFailed  = 1 // nothing removed (journal and WFP as before, or safer)
	RecoverPartial = 4 // objects removed, but the unlock could not be fully confirmed
)

// RecoverResult reports what Recover did. Lines are for the user.
type RecoverResult struct {
	Code    int
	Owned   int
	Removed int
	Lines   []string
}

func (r *RecoverResult) say(f string, a ...any) { r.Lines = append(r.Lines, fmt.Sprintf(f, a...)) }

// Recover runs emergency removal. With dryRun it only counts and changes
// nothing – neither WFP nor the journal. Otherwise (the caller has already
// obtained the user's confirmation):
//
//  1. The unlock is recorded FIRST (journal = ModeNone). If the journal cannot
//     be written it is moved aside instead; if neither works, nothing is
//     removed. So an interrupted recovery can never lead to the service
//     re-creating Strict Lockdown rules: either nothing was deleted, or the
//     journal already says "no rules".
//  2. CLUCKIFY's objects are removed in one transaction. If that fails, the
//     previous journal is restored and nothing has changed.
//  3. The result counts as full success only if the final journal note is
//     written, the journal reads back as ModeNone, and no CLUCKIFY objects
//     remain.
func Recover(st Store, w WFP, dryRun bool, now time.Time, actor string) RecoverResult {
	var r RecoverResult
	n, err := w.Owned()
	if err != nil {
		r.Code = RecoverFailed
		r.say("Could not read WFP: %v – nothing was changed.", err)
		return r
	}
	r.Owned = n
	if dryRun {
		r.say("Dry run: %d CLUCKIFY object(s) would be removed; nothing was changed (WFP and journal untouched).", n)
		return r
	}
	ts := now.UTC().Format(time.RFC3339)

	// 1. Record the unlock before deleting anything.
	prev, perr := st.Load()
	intent := &Journal{Mode: ModeNone, LastEvent: "removal by " + actor + " started " + ts}
	if prev != nil && perr == nil {
		intent.Running = prev.Running // keep the service's crash marker
		// Keep unacknowledged warnings: an emergency removal lifts rules,
		// it does not acknowledge a loss or an integrity event.
		intent.Lost, intent.LostApps, intent.LostUnclean, intent.LostAt = prev.Lost, prev.LostApps, prev.LostUnclean, prev.LostAt
		intent.Tamper, intent.TamperAt = prev.Tamper, prev.TamperAt
		intent.LostRules = prev.LostRules
	}
	discarded := false
	if err := st.Save(intent); err != nil {
		if derr := st.Discard(); derr != nil {
			r.Code = RecoverFailed
			r.say("FAILED: the unlock could not be recorded (journal write: %v; moving it aside: %v).", err, derr)
			r.say("Nothing was removed, because the service could otherwise re-create Strict Lockdown rules at its next start.")
			return r
		}
		discarded = true
		r.say("WARNING: the journal could not be written (%v); it was moved aside instead, so the service cannot re-create rules.", err)
	}

	// 2. Remove (one transaction).
	if n > 0 {
		done, err := w.Remove()
		if err != nil {
			r.Code = RecoverFailed
			r.say("FAILED (transaction aborted, no WFP object was removed): %v", err)
			switch {
			case prev == nil || perr != nil:
				r.say("The journal was left at \"no rules\" (the previous one was missing or unreadable).")
			case st.Save(prev) != nil:
				r.say("WARNING: the previous journal could not be restored; it now says \"no rules\", so the service will not repair Strict Lockdown rules.")
			default:
				r.say("The previous journal was restored.")
			}
			return r
		}
		r.Removed = done
	}

	// 3. Final note and verification.
	partial := discarded
	intent.LastEvent = fmt.Sprintf("%d CLUCKIFY object(s) removed by %s at %s", r.Removed, actor, ts)
	if !discarded {
		if err := st.Save(intent); err != nil {
			partial = true
			r.say("WARNING: the final journal note could not be written: %v", err)
		}
	}
	if j, err := st.Load(); err != nil || j.Mode != ModeNone {
		partial = true
		r.say("WARNING: the journal does not read back as \"no rules\" (%v) – the service might re-create Strict Lockdown rules.", err)
	}
	left, err := w.Owned()
	if err != nil || left != 0 {
		partial = true
		r.say("WARNING: verification found %d CLUCKIFY object(s) remaining (%v).", left, err)
	}
	if partial {
		r.Code = RecoverPartial
		r.say("Removed %d object(s), but the recovery is NOT fully confirmed – see the warnings above.", r.Removed)
		return r
	}
	r.Code = RecoverOK
	if r.Removed == 0 {
		r.say("No CLUCKIFY WFP objects found; the journal now records no active rules.")
	} else {
		r.say("Removed %d object(s). Verified: no CLUCKIFY WFP objects remain, and the journal records no active rules.", r.Removed)
	}
	return r
}

// CheckTransition decides whether a canary can be applied. Direct switching
// from Safe Recovery to Strict Lockdown is NOT allowed: both use the same
// provider and object keys, so Safe would have to be removed before Strict is
// added, and a failure in between would leave neither. Until a safe
// transition exists, the user removes the canary first.
//
// strictObjects counts live persistent or boot-time CLUCKIFY filters;
// appsBlocked reports Safe Recovery program blocks (stage C). Strict cannot be
// applied while programs are blocked: its one-transaction replace would
// silently drop those blocks.
func CheckTransition(safeActive bool, strictObjects int, appsBlocked bool, target Mode) error {
	switch target {
	case ModeSafe:
		if safeActive {
			return errors.New("the Safe Recovery canary is already active")
		}
		if strictObjects > 0 {
			return errors.New("Strict Lockdown objects exist – switching directly is disabled; remove the canary first (canary remove)")
		}
	case ModeStrict:
		if safeActive {
			return errors.New("the Safe Recovery canary is active – switching directly to Strict Lockdown is disabled until a safe transition exists; remove it first (canary remove), then apply Strict")
		}
		if appsBlocked {
			return errors.New("programs are blocked under Safe Recovery – Strict Lockdown canary is not available until they are unblocked")
		}
		// Strict → Strict is an atomic replace in one transaction.
	default:
		return fmt.Errorf("unknown mode %q", target)
	}
	return nil
}
