package canary

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeStore is an in-memory journal that can fail on demand.
type fakeStore struct {
	j          *Journal // nil = absent
	loadErr    error
	saveFailAt map[int]bool // 1-based Save call numbers that fail
	discardErr error
	saves      int
	discards   int
}

func (f *fakeStore) Load() (*Journal, error) {
	if f.loadErr != nil {
		return nil, f.loadErr
	}
	if f.j == nil {
		return &Journal{}, nil
	}
	c := *f.j
	return &c, nil
}

func (f *fakeStore) Save(j *Journal) error {
	f.saves++
	if f.saveFailAt[f.saves] {
		return errors.New("disk says no")
	}
	c := *j
	f.j = &c
	f.loadErr = nil
	return nil
}

func (f *fakeStore) Discard() error {
	f.discards++
	if f.discardErr != nil {
		return f.discardErr
	}
	f.j, f.loadErr = nil, nil
	return nil
}

func (f *fakeStore) touched() bool { return f.saves+f.discards > 0 }

// fakeWFP holds n CLUCKIFY objects.
type fakeWFP struct {
	n         int
	removeErr error
	onRemove  func() // runs when Remove is called (to inspect the journal at that moment)
	removed   bool
}

func (w *fakeWFP) Owned() (int, error) { return w.n, nil }
func (w *fakeWFP) Remove() (int, error) {
	if w.onRemove != nil {
		w.onRemove()
	}
	if w.removeErr != nil {
		return 0, w.removeErr
	}
	n := w.n
	w.n, w.removed = 0, true
	return n, nil
}

func strictJournal() *Journal {
	return &Journal{Mode: ModeStrict, AppID: appID, Hash: HashFor(ModeStrict, appID)}
}

var now = time.Date(2026, 12, 17, 21, 0, 0, 0, time.UTC)

// Finding 1: a dry run never touches the journal – with or without objects.
func TestDryRunNeverModifiesJournal(t *testing.T) {
	for _, n := range []int{0, 6} {
		st := &fakeStore{j: strictJournal()}
		w := &fakeWFP{n: n}
		r := Recover(st, w, true, now, "test")
		if r.Code != RecoverOK || st.touched() || w.removed || st.j.Mode != ModeStrict {
			t.Fatalf("n=%d: dry run changed something: %+v saves=%d discards=%d", n, r, st.saves, st.discards)
		}
	}
	// Also on disk: the file stays byte-identical.
	path := filepath.Join(t.TempDir(), JournalName)
	strictJournal().Save(path)
	before, _ := os.ReadFile(path)
	Recover(FileStore{path}, &fakeWFP{}, true, now, "test")
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("dry run modified the journal file")
	}
}

func TestRecoverSuccessPreventsRepair(t *testing.T) {
	st := &fakeStore{j: strictJournal()}
	w := &fakeWFP{n: 6}
	r := Recover(st, w, false, now, "test")
	if r.Code != RecoverOK || r.Removed != 6 || st.j.Mode != ModeNone {
		t.Fatalf("%+v", r)
	}
	// Next service start: no repair.
	if a, _ := OnStart(st.j, nil, now); a != StartNothing {
		t.Fatalf("service would act after recovery: %v", a)
	}
}

// Nothing to remove but the journal still says Strict: the unlock is
// recorded, otherwise the service would "repair" the rules.
func TestRecoverWithNoObjectsStillUnlocks(t *testing.T) {
	st := &fakeStore{j: strictJournal()}
	r := Recover(st, &fakeWFP{n: 0}, false, now, "test")
	if r.Code != RecoverOK || st.j.Mode != ModeNone {
		t.Fatalf("%+v", r)
	}
}

// Finding 2a: the final journal write fails → not reported as full success.
func TestFinalJournalFailureIsNotFullSuccess(t *testing.T) {
	st := &fakeStore{j: strictJournal(), saveFailAt: map[int]bool{2: true}}
	r := Recover(st, &fakeWFP{n: 6}, false, now, "test")
	if r.Code != RecoverPartial || !strings.Contains(strings.Join(r.Lines, "\n"), "NOT fully confirmed") {
		t.Fatalf("%+v", r)
	}
	// The intent (written first) still prevents a repair.
	if a, _ := OnStart(st.j, nil, now); a != StartNothing {
		t.Fatal("rules would be re-created")
	}
}

// Finding 2b: the journal cannot be written at all → it is moved aside, the
// removal proceeds, the result is partial, and nothing can be re-created.
func TestJournalUnwritableIsMovedAside(t *testing.T) {
	st := &fakeStore{j: strictJournal(), saveFailAt: map[int]bool{1: true, 2: true, 3: true}}
	w := &fakeWFP{n: 6}
	r := Recover(st, w, false, now, "test")
	if r.Code != RecoverPartial || !w.removed || st.discards != 1 || st.j != nil {
		t.Fatalf("%+v discards=%d", r, st.discards)
	}
	j, _ := st.Load()
	if a, _ := OnStart(j, nil, now); a != StartNothing {
		t.Fatal("rules would be re-created")
	}
}

// Finding 2c: neither writing nor moving the journal works → nothing removed.
func TestNoUnlockNoRemoval(t *testing.T) {
	st := &fakeStore{j: strictJournal(), saveFailAt: map[int]bool{1: true}, discardErr: errors.New("locked")}
	w := &fakeWFP{n: 6}
	r := Recover(st, w, false, now, "test")
	if r.Code != RecoverFailed || w.removed || st.j.Mode != ModeStrict {
		t.Fatalf("%+v", r)
	}
}

// Finding 2d: interrupted recovery. At the moment of removal the journal must
// already say "no rules", so a crash at any later point cannot lead to a
// repair; a crash earlier leaves everything as it was.
func TestInterruptedRecoveryCannotRecreate(t *testing.T) {
	st := &fakeStore{j: strictJournal()}
	w := &fakeWFP{n: 6}
	w.onRemove = func() {
		j, _ := st.Load()
		// Simulated crash here: live Strict filters may be fully present,
		// partly gone or gone – none of these may trigger a repair.
		for _, live := range [][]Filter{nil, live(ModeStrict)[:2], live(ModeStrict)} {
			c := *j
			if a, _ := OnStart(&c, live, now); a == StartRepair {
				t.Fatal("journal not unlocked before removal")
			}
		}
	}
	Recover(st, w, false, now, "test")
}

// A failed removal (transaction aborted) restores the previous journal.
func TestFailedRemovalRestoresJournal(t *testing.T) {
	st := &fakeStore{j: strictJournal()}
	r := Recover(st, &fakeWFP{n: 6, removeErr: errors.New("FWP_E_IN_USE")}, false, now, "test")
	if r.Code != RecoverFailed || st.j.Mode != ModeStrict || st.j.AppID != appID {
		t.Fatalf("%+v %+v", r, st.j)
	}
}

// Verification finds objects left → partial.
type stubbornWFP struct{ fakeWFP }

func (w *stubbornWFP) Owned() (int, error) { return 6, nil }

func TestRemainingObjectsAreNotSuccess(t *testing.T) {
	st := &fakeStore{j: strictJournal()}
	r := Recover(st, &stubbornWFP{fakeWFP{n: 6}}, false, now, "test")
	if r.Code != RecoverPartial {
		t.Fatalf("%+v", r)
	}
}

func TestFileStoreWriteFailureAndDiscard(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, JournalName)
	strictJournal().Save(path)
	// Make the atomic write fail: its temp path is a directory.
	os.Mkdir(path+".tmp", 0o700)
	r := Recover(FileStore{path}, &fakeWFP{n: 6}, false, now, "test")
	if r.Code != RecoverPartial {
		t.Fatalf("%+v", r)
	}
	j, err := LoadJournal(path)
	if err != nil || j.Mode != ModeNone {
		t.Fatalf("journal not moved aside: %+v %v", j, err)
	}
	if _, err := os.Stat(path + ".unlocked"); err != nil {
		t.Fatal("old journal not kept aside for inspection")
	}
}

// Finding 3: no direct Safe → Strict switch.
func TestCheckTransition(t *testing.T) {
	cases := []struct {
		safe   bool
		owned  int
		apps   bool
		target Mode
		ok     bool
	}{
		{false, 0, false, ModeSafe, true},
		{false, 0, false, ModeStrict, true},
		{false, 4, false, ModeStrict, true}, // Strict → Strict: atomic replace
		{true, 0, false, ModeStrict, false}, // Safe → Strict: refused
		{true, 0, false, ModeSafe, false},
		{false, 4, false, ModeSafe, false},  // Strict → Safe: refused
		{false, 0, true, ModeSafe, true},    // Safe canary next to program blocks: same session
		{false, 0, true, ModeStrict, false}, // Strict would drop program blocks
		{false, 0, false, "bogus", false},
	}
	for _, c := range cases {
		err := CheckTransition(c.safe, c.owned, c.apps, c.target)
		if (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestRecoverNamesTheActor(t *testing.T) {
	st := &fakeStore{j: strictJournal()}
	Recover(st, &fakeWFP{n: 6}, false, now, "cluckify-svc canary remove")
	if !strings.Contains(st.j.LastEvent, "removed by cluckify-svc canary remove") {
		t.Fatal(st.j.LastEvent)
	}
}
