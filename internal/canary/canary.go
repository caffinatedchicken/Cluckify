// Package canary defines the WFP 0.3 stage-B "canary" rule set and the
// platform-independent logic around it: which objects are expected in each
// recovery mode, the scope self-check (every CLUCKIFY filter may only target
// the one non-existent canary executable), the on-disk journal, and what the
// service must do at start-up after a crash, restart or reboot.
//
// Stage B never filters a real application: the only condition any CLUCKIFY
// filter may have is ALE_APP_ID == the canary executable, which does not
// exist and lives in a folder only administrators can write to.
package canary

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Mode is the recovery policy the canary is applied under.
type Mode string

const (
	ModeNone   Mode = ""
	ModeSafe   Mode = "safe"   // dynamic session owned by the service
	ModeStrict Mode = "strict" // persistent + boot-time filters
)

// Fixed object keys (lower-case GUIDs, no braces). Fixed keys make adding
// idempotent and removal exact.
const (
	SublayerKey    = "64272470-a236-4b53-befe-2ffa09be6fd3"
	SafeV4Key      = "5c2bec86-0d5d-486a-84af-1489c248235e"
	SafeV6Key      = "e89f6056-f6f8-4bce-8ccb-1d78bb28109f"
	StrictV4Key    = "6a54f4c4-b1e2-4d5a-a333-2c10afd4780b"
	StrictV6Key    = "3097c5c2-b75d-430d-9bbf-90186777f08b"
	BootV4Key      = "016d86ab-cfba-43e4-becc-35c2958e02cd"
	BootV6Key      = "26b83647-a2ee-4235-8529-a4ea38ef474d"
	FileName       = "cluckify-canary-does-not-exist.exe"
	DirName        = "canary" // under the protected install directory
	JournalName    = "wfp-journal.json"
	LayerConnectV4 = "ALE_AUTH_CONNECT_V4"
	LayerConnectV6 = "ALE_AUTH_CONNECT_V6"
	FieldAppID     = "ALE_APP_ID"
)

// Path returns the canary executable path inside installDir.
func Path(installDir string) string {
	return filepath.Join(installDir, DirName, FileName)
}

// FilterSpec is one expected filter.
type FilterSpec struct {
	Key        string
	Layer      string
	Persistent bool
	BootTime   bool
}

// Expected returns the filters a mode must have (none for ModeNone).
func Expected(m Mode) []FilterSpec {
	switch m {
	case ModeSafe:
		return []FilterSpec{{SafeV4Key, LayerConnectV4, false, false}, {SafeV6Key, LayerConnectV6, false, false}}
	case ModeStrict:
		return []FilterSpec{
			{StrictV4Key, LayerConnectV4, true, false}, {StrictV6Key, LayerConnectV6, true, false},
			{BootV4Key, LayerConnectV4, false, true}, {BootV6Key, LayerConnectV6, false, true},
		}
	}
	return nil
}

// Cond is one filter condition as read back from WFP.
type Cond struct {
	Field string
	Op    string // "==" etc.
	Value string // for ALE_APP_ID: the app ID string
}

// Filter is a CLUCKIFY-owned filter as read back from WFP.
type Filter struct {
	Key        string
	Layer      string
	Action     string // "block", "permit", "other"
	Hard       bool
	Persistent bool
	BootTime   bool
	Disabled   bool
	Conds      []Cond
}

// ScopeProblems checks that every CLUCKIFY filter is a non-hard block that
// matches exactly the canary app ID and nothing else. An empty result means
// no real application or system-wide traffic can be affected.
func ScopeProblems(fs []Filter, canaryAppID string) []string {
	var out []string
	want := strings.ToLower(canaryAppID)
	for _, f := range fs {
		id := f.Key
		if f.Action != "block" {
			out = append(out, fmt.Sprintf("filter %s: action %q (only block is allowed)", id, f.Action))
		}
		if f.Hard {
			out = append(out, fmt.Sprintf("filter %s: hard action (never allowed)", id))
		}
		if f.Layer != LayerConnectV4 && f.Layer != LayerConnectV6 {
			out = append(out, fmt.Sprintf("filter %s: layer %s (only ALE connect layers allowed)", id, f.Layer))
		}
		if len(f.Conds) != 1 {
			out = append(out, fmt.Sprintf("filter %s: %d conditions (exactly one app-ID condition required – without it the filter would be system-wide)", id, len(f.Conds)))
			continue
		}
		c := f.Conds[0]
		if c.Field != FieldAppID || c.Op != "==" || strings.ToLower(c.Value) != want || want == "" {
			out = append(out, fmt.Sprintf("filter %s: condition %s %s %q is not the canary", id, c.Field, c.Op, c.Value))
		}
	}
	return out
}

// Presence compares live CLUCKIFY filters with what mode m expects.
type Presence struct {
	Expected int
	Present  int      // expected filters found
	Missing  []string // expected keys not found
	Extra    []string // CLUCKIFY filters that the mode does not expect
	Disabled int      // expected filters present but disabled by BFE
}

// Compare returns the presence of mode m's filters among fs.
func Compare(m Mode, fs []Filter) Presence {
	have := map[string]Filter{}
	for _, f := range fs {
		have[f.Key] = f
	}
	exp := Expected(m)
	p := Presence{Expected: len(exp)}
	want := map[string]bool{}
	for _, e := range exp {
		want[e.Key] = true
		f, ok := have[e.Key]
		if !ok || f.Persistent != e.Persistent || f.BootTime != e.BootTime || f.Layer != e.Layer {
			p.Missing = append(p.Missing, e.Key)
			continue
		}
		p.Present++
		if f.Disabled {
			p.Disabled++
		}
	}
	for _, f := range fs {
		if !want[f.Key] {
			p.Extra = append(p.Extra, f.Key)
		}
	}
	sort.Strings(p.Extra)
	return p
}

// Journal is the service's on-disk record of what should be active.
type Journal struct {
	Mode      Mode      `json:"mode"`
	AppPath   string    `json:"appPath,omitempty"`
	AppID     string    `json:"appId,omitempty"`
	Applied   time.Time `json:"applied,omitempty"`
	Hash      string    `json:"hash,omitempty"` // of mode+appId+expected keys
	Running   bool      `json:"running"`        // service marker: true while running
	Lost      string    `json:"lost,omitempty"` // unacknowledged Safe-Recovery loss
	LostAt    time.Time `json:"lostAt,omitempty"`
	LastEvent string    `json:"lastEvent,omitempty"`
}

// HashFor returns the integrity hash of a journal's rule set.
func HashFor(m Mode, appID string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n", m, strings.ToLower(appID))
	for _, f := range Expected(m) {
		fmt.Fprintf(h, "%s %s %v %v\n", f.Key, f.Layer, f.Persistent, f.BootTime)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// LoadJournal reads the journal; a missing file is an empty journal.
func LoadJournal(path string) (*Journal, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Journal{}, nil
	}
	if err != nil {
		return nil, err
	}
	var j Journal
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("journal %s is corrupt: %w", path, err)
	}
	if j.Mode != ModeNone && j.Hash != HashFor(j.Mode, j.AppID) {
		return nil, fmt.Errorf("journal %s failed its integrity check", path)
	}
	return &j, nil
}

// Save writes the journal atomically (temp file + rename).
func (j *Journal) Save(path string) error {
	if j.Mode != ModeNone {
		j.Hash = HashFor(j.Mode, j.AppID)
	} else {
		j.Hash = ""
	}
	b, _ := json.MarshalIndent(j, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// StartAction is what the service must do at start-up.
type StartAction int

const (
	StartNothing    StartAction = iota
	StartVerifyOK               // strict: all filters present – nothing to repair
	StartRepair                 // strict: filters missing – re-add them in one transaction and report
	StartReportLost             // safe: the dynamic filters died with the previous service process – report, never re-apply silently
)

// OnStart decides what to do when the service starts. live are the current
// CLUCKIFY filters. The journal is updated in place (Running marker, Lost).
func OnStart(j *Journal, live []Filter, now time.Time) (StartAction, string) {
	unclean := j.Running
	j.Running = true
	switch j.Mode {
	case ModeStrict:
		p := Compare(ModeStrict, live)
		if p.Disabled > 0 {
			// Disabled filters enforce nothing: this is not "intact".
			msg := fmt.Sprintf("Strict Lockdown canary: %d of %d filters DISABLED by Windows at service start – repairing", p.Disabled, p.Expected)
			j.LastEvent = msg
			return StartRepair, msg
		}
		if len(p.Missing) == 0 {
			msg := "Strict Lockdown canary intact after service start"
			if unclean {
				msg += " (previous service process ended uncleanly)"
			}
			j.LastEvent = msg
			return StartVerifyOK, msg
		}
		msg := fmt.Sprintf("Strict Lockdown canary: %d of %d filters missing at service start – repairing", len(p.Missing), p.Expected)
		j.LastEvent = msg
		return StartRepair, msg
	case ModeSafe:
		how := "service was stopped"
		if unclean {
			how = "service process ended uncleanly (crash or kill)"
		}
		msg := "Safe Recovery canary was removed because the " + how + "; it is NOT re-applied automatically"
		j.Lost = msg
		j.LostAt = now
		j.Mode = ModeNone
		j.AppID, j.AppPath = "", ""
		j.LastEvent = msg
		return StartReportLost, msg
	}
	if unclean {
		j.LastEvent = "previous service process ended uncleanly"
	}
	return StartNothing, ""
}
