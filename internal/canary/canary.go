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
	LayerRecvV4    = "ALE_AUTH_RECV_ACCEPT_V4"
	LayerRecvV6    = "ALE_AUTH_RECV_ACCEPT_V6"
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
	// Permit marks the one permit filter of a proxy binding (stage E): it
	// allows the program exactly one TCP destination, Remote ("127.0.0.1:3686"
	// or "[::1]:3686"). All other filters are blocks.
	Permit bool
	Remote string
}

// Expected returns the filters a mode must have (none for ModeNone).
func Expected(m Mode) []FilterSpec {
	switch m {
	case ModeSafe:
		return []FilterSpec{{Key: SafeV4Key, Layer: LayerConnectV4, Persistent: false, BootTime: false}, {Key: SafeV6Key, Layer: LayerConnectV6, Persistent: false, BootTime: false}}
	case ModeStrict:
		return []FilterSpec{
			{Key: StrictV4Key, Layer: LayerConnectV4, Persistent: true, BootTime: false}, {Key: StrictV6Key, Layer: LayerConnectV6, Persistent: true, BootTime: false},
			{Key: BootV4Key, Layer: LayerConnectV4, Persistent: false, BootTime: true}, {Key: BootV6Key, Layer: LayerConnectV6, Persistent: false, BootTime: true},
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
func ScopeProblems(fs []Filter, allowedAppIDs ...string) []string {
	var out []string
	allowed := map[string]bool{}
	for _, id := range allowedAppIDs {
		if id != "" {
			allowed[strings.ToLower(id)] = true
		}
	}
	for _, f := range fs {
		id := f.Key
		if f.Action != "block" {
			out = append(out, fmt.Sprintf("filter %s: action %q (only block is allowed)", id, f.Action))
		}
		if f.Hard {
			out = append(out, fmt.Sprintf("filter %s: hard action (never allowed)", id))
		}
		switch f.Layer {
		case LayerConnectV4, LayerConnectV6, LayerRecvV4, LayerRecvV6:
		default:
			out = append(out, fmt.Sprintf("filter %s: layer %s (only ALE connect/accept layers allowed)", id, f.Layer))
		}
		if len(f.Conds) != 1 {
			out = append(out, fmt.Sprintf("filter %s: %d conditions (exactly one app-ID condition required – without it the filter would be system-wide)", id, len(f.Conds)))
			continue
		}
		c := f.Conds[0]
		if c.Field != FieldAppID || c.Op != "==" || !allowed[strings.ToLower(c.Value)] {
			out = append(out, fmt.Sprintf("filter %s: condition %s %s %q is not the canary or a chosen program", id, c.Field, c.Op, c.Value))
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

// Compare returns the presence of mode m's canary filters among fs (app
// filters count as unexpected; use CompareSpecs with ExpectedFor).
func Compare(m Mode, fs []Filter) Presence { return CompareSpecs(Expected(m), fs) }

// CompareSpecs returns the presence of the expected filters among fs.
func CompareSpecs(exp []FilterSpec, fs []Filter) Presence {
	have := map[string]Filter{}
	for _, f := range fs {
		have[f.Key] = f
	}
	p := Presence{Expected: len(exp)}
	want := map[string]bool{}
	for _, e := range exp {
		want[e.Key] = true
		f, ok := have[e.Key]
		if !ok || f.Persistent != e.Persistent || f.BootTime != e.BootTime || f.Layer != e.Layer || (f.Action == "permit") != e.Permit {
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
	Mode    Mode      `json:"mode"`
	AppPath string    `json:"appPath,omitempty"`
	AppID   string    `json:"appId,omitempty"`
	Applied time.Time `json:"applied,omitempty"`
	Hash    string    `json:"hash,omitempty"` // of mode+appId+expected keys
	Running bool      `json:"running"`        // service marker: true while running
	Lost    string    `json:"lost,omitempty"` // unacknowledged Safe Recovery loss
	// LostApps / LostUnclean describe a lost program block in structured
	// form, so the GUI can show it in the user's language.
	LostApps    []string `json:"lostApps,omitempty"`
	LostUnclean bool     `json:"lostUnclean,omitempty"`
	// LostRules are the Safe Recovery rules that ended with the service.
	// They are never re-applied automatically; the user can re-apply them
	// explicitly (app reapply), after the program identity is re-checked.
	LostRules []AppRule `json:"lostRules,omitempty"`
	// Startup window of the last automatic re-apply after a clean stop:
	// when it happened, how long after Windows started, and which locked
	// programs were already running (their earlier connections are not
	// covered until they are restarted).
	ReappliedAt     time.Time `json:"reappliedAt,omitempty"`
	ReappliedUptime int64     `json:"reappliedUptime,omitempty"` // seconds since Windows started
	PreLockRunning  []string  `json:"preLockRunning,omitempty"`
	LostAt          time.Time `json:"lostAt,omitempty"`
	LastEvent       string    `json:"lastEvent,omitempty"`
	// Apps are programs blocked by CLUCKIFY, all under the same policy:
	// AppMode "" / "safe" = Safe Recovery (stage C, dynamic, dies with the
	// service); "strict" = Strict Lockdown (stage D, persistent + boot-time,
	// survives crashes, service stops and reboots).
	Apps    []AppRule `json:"apps,omitempty"`
	AppMode Mode      `json:"appMode,omitempty"`
	// Tamper is the last integrity event: Strict Lockdown filters found
	// missing or disabled while the journal says they must exist (and what
	// the service did about it). Not part of the hash; shown as a critical
	// warning until the user acknowledges it.
	Tamper   string    `json:"tamper,omitempty"`
	TamperAt time.Time `json:"tamperAt,omitempty"`
}

// AppRule is one program rule: a block (stage C/D) or a proxy binding
// (stage E: the program may only reach its CLUCKIFY endpoint).
type AppRule struct {
	Path    string    `json:"path"`
	AppID   string    `json:"appId"`
	Applied time.Time `json:"applied"`
	// Kind is "" for a block, KindProxy for a proxy binding.
	Kind string `json:"kind,omitempty"`
	// Endpoint is the only destination a bound program may reach
	// ("127.0.0.1:3686" or "[::1]:3686").
	Endpoint string `json:"endpoint,omitempty"`
	// Identity of the program file when it was bound: WFP matches the path
	// only, so a changed file is reported (not silently trusted).
	SHA256  string    `json:"sha256,omitempty"`
	Size    int64     `json:"size,omitempty"`
	ModTime time.Time `json:"modTime,omitempty"`
	// IdentityChanged is set once the file no longer matches SHA256.
	IdentityChanged bool `json:"identityChanged,omitempty"`
	// Signer is who validly signed the program file (Authenticode), "" if
	// unsigned. A changed file with a valid signature from the SAME signer
	// is a trusted update: the identity is refreshed with a calm note.
	Signer string `json:"signer,omitempty"`
	// SignerIssuer is the certificate authority that issued Signer's
	// certificate; a trusted update must match both.
	SignerIssuer string `json:"signerIssuer,omitempty"`
}

// KindProxy marks a proxy binding.
const KindProxy = "proxy"

// HashFor returns the integrity hash of a journal's rule set.
func HashFor(m Mode, appID string, apps ...AppRule) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n", m, strings.ToLower(appID))
	for _, f := range Expected(m) {
		fmt.Fprintf(h, "%s %s %v %v\n", f.Key, f.Layer, f.Persistent, f.BootTime)
	}
	// Apps are appended only when present, so journals written before
	// stage C keep their hash.
	for _, a := range apps {
		fmt.Fprintf(h, "app %s %s\n", strings.ToLower(a.AppID), a.Path)
		if a.Kind != "" { // stage C/D journals keep their hash
			fmt.Fprintf(h, "kind %s %s %s\n", a.Kind, a.Endpoint, a.SHA256)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (j *Journal) hash() string {
	h := HashFor(j.Mode, j.AppID, j.Apps...)
	if j.AppMode == ModeStrict {
		// Only Strict program blocks change the hash, so stage B/C journals
		// keep theirs. A journal edited from Strict to Safe would otherwise
		// make the service skip the repair of removed persistent filters.
		sum := sha256.Sum256([]byte(h + "\nappmode strict"))
		return hex.EncodeToString(sum[:])
	}
	return h
}

func (j *Journal) needsHash() bool { return j.Mode != ModeNone || len(j.Apps) > 0 }

// MaxApps bounds how many programs may be blocked at once (stage C and D).
const MaxApps = 4

func nameKey(ns, appID, layer string) string {
	sum := sha256.Sum256([]byte(ns + "|" + strings.ToLower(appID) + "|" + layer))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x50 // name-based (version 5 layout)
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	x := hex.EncodeToString(b)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

// AppKeys returns the four deterministic filter keys for a program
// (connect and accept, IPv4 and IPv6). Deterministic keys make adding
// idempotent and removal exact.
func AppKeys(appID string) [4]FilterSpec {
	key := func(layer string) string { return nameKey("cluckify-app", appID, layer) }
	return [4]FilterSpec{
		{Key: key(LayerConnectV4), Layer: LayerConnectV4, Persistent: false, BootTime: false},
		{Key: key(LayerConnectV6), Layer: LayerConnectV6, Persistent: false, BootTime: false},
		{Key: key(LayerRecvV4), Layer: LayerRecvV4, Persistent: false, BootTime: false},
		{Key: key(LayerRecvV6), Layer: LayerRecvV6, Persistent: false, BootTime: false},
	}
}

// StrictAppKeys returns the six Strict Lockdown filters for a program:
// persistent connect + accept for IPv4 and IPv6 (enforced whenever BFE
// runs), and boot-time connect for IPv4 and IPv6 (enforced from early boot
// until BFE has loaded the persistent filters). Same pattern as the Strict
// canary verified in stage B. Keys differ from the Safe ones, so a block can
// never be mistaken for the other policy.
func StrictAppKeys(appID string) [6]FilterSpec {
	key := func(kind, layer string) string { return nameKey("cluckify-app-strict-"+kind, appID, layer) }
	return [6]FilterSpec{
		{Key: key("p", LayerConnectV4), Layer: LayerConnectV4, Persistent: true, BootTime: false},
		{Key: key("p", LayerConnectV6), Layer: LayerConnectV6, Persistent: true, BootTime: false},
		{Key: key("p", LayerRecvV4), Layer: LayerRecvV4, Persistent: true, BootTime: false},
		{Key: key("p", LayerRecvV6), Layer: LayerRecvV6, Persistent: true, BootTime: false},
		{Key: key("b", LayerConnectV4), Layer: LayerConnectV4, Persistent: false, BootTime: true},
		{Key: key("b", LayerConnectV6), Layer: LayerConnectV6, Persistent: false, BootTime: true},
	}
}

// KeysFor returns a program rule's filters under the journal's policy.
func (j *Journal) KeysFor(a AppRule) []FilterSpec {
	strict := j.AppMode == ModeStrict
	if a.Kind == KindProxy {
		return ProxyKeys(a.AppID, a.Endpoint, strict)
	}
	if strict {
		k := StrictAppKeys(a.AppID)
		return k[:]
	}
	k := AppKeys(a.AppID)
	return k[:]
}

// ExpectedFor returns every filter the journal says should be active.
func ExpectedFor(j *Journal) []FilterSpec {
	exp := Expected(j.Mode)
	for _, a := range j.Apps {
		exp = append(exp, j.KeysFor(a)...)
	}
	return exp
}

// Class is the persistence class in use: ModeSafe if anything (canary or
// programs) runs under Safe Recovery, ModeStrict if anything runs under
// Strict Lockdown, ModeNone otherwise. The two never mix: they share the
// provider and sublayer, which are either dynamic or persistent.
func (j *Journal) Class() Mode {
	switch {
	case j.Mode == ModeStrict || (len(j.Apps) > 0 && j.AppMode == ModeStrict):
		return ModeStrict
	case j.Mode == ModeSafe || len(j.Apps) > 0:
		return ModeSafe
	}
	return ModeNone
}

// Bound is one filter together with the app ID it must match.
type Bound struct {
	Spec  FilterSpec
	AppID string
	App   bool // a chosen program (false: the canary)
	Proxy bool // part of a proxy binding (stage E)
}

// StrictSet is the complete persistent + boot-time rule set the journal
// requires (Strict canary and Strict program blocks). It is always applied
// as a whole, in one transaction.
func StrictSet(j *Journal) []Bound {
	var out []Bound
	if j.Mode == ModeStrict {
		for _, s := range Expected(ModeStrict) {
			out = append(out, Bound{s, j.AppID, false, false})
		}
	}
	if j.AppMode == ModeStrict {
		for _, a := range j.Apps {
			for _, s := range j.KeysFor(a) {
				out = append(out, Bound{s, a.AppID, true, a.Kind == KindProxy})
			}
		}
	}
	return out
}

// CheckAppBlock decides whether a program may be blocked under target.
// Safe and Strict never mix and there is no direct switching: the user
// unblocks everything under one policy before using the other.
func CheckAppBlock(j *Journal, target Mode, strictObjects int) error {
	if len(j.Apps) >= MaxApps {
		return fmt.Errorf("at most %d programs can be blocked", MaxApps)
	}
	class := j.Class()
	switch target {
	case ModeSafe:
		if class == ModeStrict {
			return errors.New("Strict Lockdown is active (canary or programs) – Safe Recovery blocks are not available until it is removed; direct switching is disabled")
		}
		if strictObjects > 0 {
			return errors.New("persistent CLUCKIFY filters exist that the journal does not record – check them with cluckify-recover --list")
		}
	case ModeStrict:
		if class == ModeSafe {
			return errors.New("Safe Recovery is active (canary or programs) – unblock or remove it first; direct switching to Strict Lockdown is disabled")
		}
	default:
		return fmt.Errorf("unknown mode %q", target)
	}
	return nil
}

// AllowedIDs returns the app IDs CLUCKIFY filters may target.
func AllowedIDs(j *Journal, canaryAppID string) []string {
	ids := []string{canaryAppID}
	for _, a := range j.Apps {
		ids = append(ids, a.AppID)
	}
	return ids
}

// HasApp reports whether appID is in the journal.
func (j *Journal) HasApp(appID string) bool {
	for _, a := range j.Apps {
		if strings.EqualFold(a.AppID, appID) {
			return true
		}
	}
	return false
}

// RemoveApp drops appID from the journal; reports whether it was there.
func (j *Journal) RemoveApp(appID string) bool {
	for i, a := range j.Apps {
		if strings.EqualFold(a.AppID, appID) {
			j.Apps = append(j.Apps[:i], j.Apps[i+1:]...)
			return true
		}
	}
	return false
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
	if j.needsHash() && j.Hash != j.hash() {
		return nil, fmt.Errorf("journal %s failed its integrity check", path)
	}
	return &j, nil
}

// Save writes the journal atomically (temp file + rename).
func (j *Journal) Save(path string) error {
	if j.needsHash() {
		j.Hash = j.hash()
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
	// Program blocks are Safe Recovery only: they died with the previous
	// service process. Report loudly – the programs had unrestricted network
	// access from then on – and never re-apply them silently.
	var appsLost string
	if len(j.Apps) > 0 && j.AppMode != ModeStrict {
		var names []string
		for _, a := range j.Apps {
			names = append(names, a.Path)
		}
		how := "the service was stopped"
		if unclean {
			how = "the service process ended uncleanly (crash or kill)"
		}
		appsLost = "program block(s) removed because " + how + " – these programs had unrestricted network access from then on and are NOT blocked again automatically: " + strings.Join(names, ", ")
		j.LostRules = append([]AppRule(nil), j.Apps...)
		j.Apps, j.AppMode = nil, ModeNone
		j.LostApps, j.LostUnclean = names, unclean
		j.Lost, j.LostAt, j.LastEvent = appsLost, now, appsLost
	}
	act, msg := onStartCanary(j, live, now, unclean)
	if appsLost != "" {
		if act == StartNothing || act == StartVerifyOK {
			act = StartReportLost
		}
		if j.Lost != appsLost { // canary lost too: keep both
			j.Lost = appsLost + "; " + j.Lost
		}
		j.LastEvent = j.Lost
		msg = j.Lost
	}
	return act, msg
}

// strictWhat names what Strict Lockdown protects, for messages.
func strictWhat(j *Journal) string {
	var parts []string
	if j.Mode == ModeStrict {
		parts = append(parts, "canary")
	}
	if j.AppMode == ModeStrict {
		for _, a := range j.Apps {
			parts = append(parts, filepath.Base(a.Path))
		}
	}
	return strings.Join(parts, ", ")
}

// CheckStrict compares the live filters with the journal's Strict set.
// repair is true if any are missing or disabled (a disabled filter enforces
// nothing, so it does not count as intact).
func CheckStrict(j *Journal, live []Filter) (repair bool, msg string) {
	if j.Class() != ModeStrict {
		return false, ""
	}
	var exp []FilterSpec
	for _, b := range StrictSet(j) {
		exp = append(exp, b.Spec)
	}
	p := CompareSpecs(exp, live)
	what := strictWhat(j)
	switch {
	case len(p.Missing) > 0 && p.Disabled > 0:
		return true, fmt.Sprintf("Strict Lockdown (%s): %d of %d filters missing and %d DISABLED", what, len(p.Missing), p.Expected, p.Disabled)
	case len(p.Missing) > 0:
		return true, fmt.Sprintf("Strict Lockdown (%s): %d of %d filters missing", what, len(p.Missing), p.Expected)
	case p.Disabled > 0:
		return true, fmt.Sprintf("Strict Lockdown (%s): %d of %d filters DISABLED by Windows", what, p.Disabled, p.Expected)
	}
	return false, fmt.Sprintf("Strict Lockdown (%s): all %d filters present and enabled", what, p.Expected)
}

func onStartCanary(j *Journal, live []Filter, now time.Time, unclean bool) (StartAction, string) {
	if j.Class() == ModeStrict {
		repair, msg := CheckStrict(j, live)
		if repair {
			msg += " at service start – repairing"
			j.LastEvent = msg
			j.Tamper, j.TamperAt = msg, now
			return StartRepair, msg
		}
		msg = strings.Replace(msg, ": all ", " intact after service start: all ", 1)
		if unclean {
			msg += " (previous service process ended uncleanly)"
		}
		j.LastEvent = msg
		return StartVerifyOK, msg
	}
	switch j.Mode {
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
