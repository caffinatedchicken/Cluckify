// Package svcproto defines the request/response protocol between the
// unprivileged CLUCKIFY GUI and the privileged cluckify-svc Windows service,
// plus the read-only WFP status model. It is plain Go (no Windows APIs) so it
// can be tested on any platform and imported by both sides without pulling
// the service's dependencies into the portable Cluckify.exe.
//
// Stage A of WFP 0.3 was strictly read-only ("ping", "status"). Stage B adds
// the canary operations, which may only change CLUCKIFY's own rules for one
// non-existent test executable and require an elevated (administrator)
// client. Any other operation is rejected.
package svcproto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Version of the pipe protocol.
const Version = 1

// Stage identifies what the service is allowed to do.
const Stage = "E"

// Names shared by the service, the recovery tool and the GUI.
const (
	ServiceName        = "CluckifyService"
	ServiceDisplayName = "CLUCKIFY service"
	PipeName           = `\\.\pipe\cluckify-svc`
	InstallDirName     = "CLUCKIFY" // under %ProgramFiles%
	ServiceExe         = "cluckify-svc.exe"
	RecoverExe         = "cluckify-recover.exe"

	// ProviderKey is the GUID of CLUCKIFY's own WFP provider. Every WFP
	// object CLUCKIFY will ever create (stage B onwards) is owned by it, so
	// recovery and uninstall can remove exactly CLUCKIFY's objects and
	// nothing else. Stage B creates only the canary test rules.
	ProviderKey = "c4da4c93-1f78-4bd0-a5f7-eecadc9ca3e0"
)

// Security descriptors (SDDL).
const (
	// PipeSDDL: SYSTEM and Administrators full access; interactive users
	// read/write (to send requests). Protected (P) – no inherited entries.
	// Remote clients are additionally rejected with PIPE_REJECT_REMOTE_CLIENTS
	// and the network SID is denied explicitly.
	PipeSDDL = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"
	// InstallDirSDDL: SYSTEM and Administrators full control; users read and
	// execute only, so the privileged binaries cannot be replaced by a normal
	// user. Protected, inherited to files and subfolders.
	InstallDirSDDL = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
	// DataDirSDDL: service state and logs (ProgramData). Users may read.
	DataDirSDDL = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
)

// Limits.
const (
	MaxRequestBytes  = 4 << 10
	MaxResponseBytes = 4 << 20
	IOTimeout        = 5 * time.Second
)

// Operations.
const (
	OpPing   = "ping"
	OpStatus = "status"
	// Stage B write operations (elevated clients only).
	OpCanarySafe   = "canary-safe"   // apply the canary under Safe Recovery
	OpCanaryStrict = "canary-strict" // apply the canary under Strict Lockdown
	OpCanaryRemove = "canary-remove" // remove all CLUCKIFY objects (warnings are kept; acknowledge with OpAck)
	// Stage C (elevated clients only): block one chosen program under Safe
	// Recovery, or lift the block. These are the only requests with a path.
	OpAppBlock   = "app-block"
	OpAppUnblock = "app-unblock"
	// Stage D (elevated clients only): block one chosen program under
	// Strict Lockdown (persistent + boot-time; survives crashes, service
	// stops and reboots). Unblocking uses OpAppUnblock.
	OpAppBlockStrict = "app-block-strict"
	// OpAck acknowledges the unresolved loss / integrity warnings the
	// service keeps (Lost, Tamper). Changes no WFP state, but the journal.
	OpAck = "ack"
	// Stage E (elevated clients only): bind a program to a CLUCKIFY
	// endpoint – it may then only reach that endpoint (TCP, loopback);
	// everything else is blocked. Path + Endpoint. Unbinding uses
	// OpAppUnblock. OpAppReapply re-applies Safe Recovery rules that ended
	// with the service (explicitly, never automatically).
	OpAppBind       = "app-bind"
	OpAppBindStrict = "app-bind-strict"
	OpAppReapply    = "app-reapply"
)

// MaxPathLen bounds the program path in a request.
const MaxPathLen = 1024

// IsWriteOp reports whether op changes WFP state (requires elevation).
func IsWriteOp(op string) bool {
	switch op {
	case OpCanarySafe, OpCanaryStrict, OpCanaryRemove, OpAppBlock, OpAppUnblock, OpAppBlockStrict, OpAck,
		OpAppBind, OpAppBindStrict, OpAppReapply:
		return true
	}
	return false
}

// needsPath reports whether op carries a program path.
func needsPath(op string) bool {
	return op == OpAppBlock || op == OpAppUnblock || op == OpAppBlockStrict || op == OpAppBind || op == OpAppBindStrict
}

func needsEndpoint(op string) bool { return op == OpAppBind || op == OpAppBindStrict }

// MaxEndpointLen bounds the endpoint in a request ("[::1]:65535").
const MaxEndpointLen = 64

// Request is one client request (one JSON object per line).
type Request struct {
	V        int    `json:"v"`
	Op       string `json:"op"`
	Path     string `json:"path,omitempty"`     // only for app operations
	Endpoint string `json:"endpoint,omitempty"` // only for app-bind
}

// Response is the service's answer.
type Response struct {
	V      int     `json:"v"`
	OK     bool    `json:"ok"`
	Error  string  `json:"error,omitempty"`
	Stage  string  `json:"stage"`
	Status *Status `json:"status,omitempty"`
}

// ErrBadRequest is returned for malformed or disallowed requests.
var ErrBadRequest = errors.New("bad request")

// ParseRequest validates a raw request line. Unknown fields, unknown
// operations, other protocol versions and oversized input are rejected.
func ParseRequest(b []byte) (Request, error) {
	var r Request
	if len(b) == 0 || len(b) > MaxRequestBytes {
		return r, fmt.Errorf("%w: size %d", ErrBadRequest, len(b))
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}
	if dec.More() {
		return r, fmt.Errorf("%w: trailing data", ErrBadRequest)
	}
	if r.V != Version {
		return r, fmt.Errorf("%w: protocol version %d", ErrBadRequest, r.V)
	}
	switch r.Op {
	case OpPing, OpStatus, OpCanarySafe, OpCanaryStrict, OpCanaryRemove, OpAppBlock, OpAppUnblock, OpAppBlockStrict, OpAck,
		OpAppBind, OpAppBindStrict, OpAppReapply:
		switch {
		case needsEndpoint(r.Op) && (r.Endpoint == "" || len(r.Endpoint) > MaxEndpointLen):
			return r, fmt.Errorf("%w: %s needs an endpoint (max %d bytes)", ErrBadRequest, r.Op, MaxEndpointLen)
		case !needsEndpoint(r.Op) && r.Endpoint != "":
			return r, fmt.Errorf("%w: %s takes no endpoint", ErrBadRequest, r.Op)
		case needsPath(r.Op) && (r.Path == "" || len(r.Path) > MaxPathLen):
			return r, fmt.Errorf("%w: %s needs a program path (max %d bytes)", ErrBadRequest, r.Op, MaxPathLen)
		case !needsPath(r.Op) && r.Path != "":
			return r, fmt.Errorf("%w: %s takes no path", ErrBadRequest, r.Op)
		}
		return r, nil
	}
	return r, fmt.Errorf("%w: operation %q is not available in stage %s", ErrBadRequest, r.Op, Stage)
}

// EncodeRequest returns the wire form of a request.
func EncodeRequest(op string) []byte { return EncodeRequestPath(op, "") }

// EncodeRequestBind returns the wire form of a bind request.
func EncodeRequestBind(op, path, endpoint string) []byte {
	b, _ := json.Marshal(Request{V: Version, Op: op, Path: path, Endpoint: endpoint})
	return append(b, '\n')
}

// EncodeRequestPath returns the wire form of a request with a program path.
func EncodeRequestPath(op, path string) []byte {
	b, _ := json.Marshal(Request{V: Version, Op: op, Path: path})
	return append(b, '\n')
}

// --- read-only status model ---------------------------------------------

// Status is what the service reports.
type Status struct {
	ServiceVersion string        `json:"serviceVersion"`
	Time           time.Time     `json:"time"`
	WFP            *WFPSummary   `json:"wfp,omitempty"`
	Firewall       FirewallState `json:"firewall"`
	Canary         *CanaryStatus `json:"canary,omitempty"`
	Errors         []string      `json:"errors,omitempty"`
}

// CanaryStatus describes the stage-B canary rule set as the service sees it.
type CanaryStatus struct {
	Mode       string    `json:"mode"` // "", "safe", "strict"
	Path       string    `json:"path"`
	PathExists bool      `json:"pathExists"` // must be false
	AppID      string    `json:"appId,omitempty"`
	Applied    time.Time `json:"applied,omitempty"`
	Expected   int       `json:"expected"`
	Present    int       `json:"present"`
	Disabled   int       `json:"disabled"`          // present but disabled by BFE (provider's service not auto-start)
	Missing    []string  `json:"missing,omitempty"` // expected filter keys not found
	Extra      []string  `json:"extra,omitempty"`   // CLUCKIFY filters the mode does not expect
	// Scope: problems found by checking every CLUCKIFY filter targets only
	// the canary. Empty + ScopeChecked = no real traffic can be affected.
	Scope        []string    `json:"scope,omitempty"`
	ScopeChecked bool        `json:"scopeChecked"`
	Apps         []AppStatus `json:"apps,omitempty"` // stage C program blocks
	Lost         string      `json:"lost,omitempty"` // unacknowledged Safe Recovery loss
	LostApps     []string    `json:"lostApps,omitempty"`
	LostUnclean  bool        `json:"lostUnclean,omitempty"`
	LostAt       time.Time   `json:"lostAt,omitempty"`
	LastEvent    string      `json:"lastEvent,omitempty"`
	// AppMode is the policy of the program blocks: "" / "safe" or "strict".
	AppMode string `json:"appMode,omitempty"`
	// Tamper is an unacknowledged integrity event: Strict Lockdown filters
	// found missing or disabled, and what the service did about it.
	Tamper   string    `json:"tamper,omitempty"`
	TamperAt time.Time `json:"tamperAt,omitempty"`
	// Reapply lists Safe Recovery rules that ended with the service and can
	// be re-applied on request (never automatically).
	Reapply []AppStatus `json:"reapply,omitempty"`
	// Startup window of the last automatic re-apply (see canary.Journal).
	ReappliedAt     time.Time `json:"reappliedAt,omitempty"`
	ReappliedUptime int64     `json:"reappliedUptime,omitempty"`
	PreLockRunning  []string  `json:"preLockRunning,omitempty"`
	Error           string    `json:"error,omitempty"`
}

// FirewallState is the Windows Firewall (Defender Firewall) profile state as
// read from its policy; nil = unknown.
type FirewallState struct {
	Domain  *bool `json:"domain,omitempty"`
	Private *bool `json:"private,omitempty"`
	Public  *bool `json:"public,omitempty"`
}

// Kind of WFP provider, for display and for the audit.
type Kind string

const (
	KindCluckify  Kind = "cluckify"
	KindProtonVPN Kind = "protonvpn"
	KindWireGuard Kind = "wireguard"
	KindOpenVPN   Kind = "openvpn"
	KindWinFW     Kind = "windows-firewall"
	KindMicrosoft Kind = "microsoft"
	KindNone      Kind = "no-provider"
	KindOther     Kind = "other"
)

// ProviderInfo summarises one provider and the filters it owns.
type ProviderInfo struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Kind        Kind   `json:"kind"`
	ServiceName string `json:"serviceName,omitempty"`
	Persistent  bool   `json:"persistent"`
	Disabled    bool   `json:"disabled"`
	Sublayers   int    `json:"sublayers"`
	Filters     int    `json:"filters"`
	PersistentF int    `json:"persistentFilters"`
	BootTimeF   int    `json:"bootTimeFilters"`
	Block       int    `json:"block"`
	Permit      int    `json:"permit"`
	HardPermit  int    `json:"hardPermit"`
	Other       int    `json:"otherActions"`
}

// WFPSummary is the read-only view of the Windows Filtering Platform.
type WFPSummary struct {
	Providers       []ProviderInfo `json:"providers"`
	TotalFilters    int            `json:"totalFilters"`
	TotalSublayers  int            `json:"totalSublayers"`
	CluckifyObjects int            `json:"cluckifyObjects"` // providers + sublayers + filters owned by CLUCKIFY
	// HardLoopback names other software's HARD permits for outgoing loopback
	// connections ("ProtonVPN permit IPv4 loopback (ProtonVPN Dynamic
	// Provider)"). A hard permit wins over CLUCKIFY's soft blocks, so a
	// locked program can reach other local programs (measured 2026-12-26).
	HardLoopback []string      `json:"hardLoopback,omitempty"`
	EnumeratedIn time.Duration `json:"enumeratedIn"`
}

// Has reports whether a provider of the given kind is present.
func (w *WFPSummary) Has(k Kind) bool {
	if w == nil {
		return false
	}
	for _, p := range w.Providers {
		if p.Kind == k {
			return true
		}
	}
	return false
}

// ProviderRec, SublayerRec and FilterRec are the minimal raw facts the
// Windows side collects; Summarize turns them into a WFPSummary.
type ProviderRec struct {
	Key, Name, Description, ServiceName string
	Persistent, Disabled                bool
}

type SublayerRec struct {
	Key, Provider string
}

// Action of a filter as far as the summary cares.
type Action int

const (
	ActBlock Action = iota
	ActPermit
	ActOther // callouts, continue
)

type FilterRec struct {
	Provider             string // "" = none
	Action               Action
	Hard                 bool
	Persistent, BootTime bool
	// LoopbackConnect: the filter permits outgoing loopback connections
	// (ALE auth connect, loopback flag or 127.0.0.0/8 / ::1). Name is set
	// only for such filters.
	LoopbackConnect bool
	Name            string
}

// Classify guesses a provider's kind from its key, name and description.
func Classify(key, name, desc string) Kind {
	if strings.EqualFold(normGUID(key), ProviderKey) {
		return KindCluckify
	}
	s := strings.ToLower(name + " " + desc)
	switch {
	case strings.Contains(s, "protonvpn") || strings.Contains(s, "proton vpn"):
		return KindProtonVPN
	case strings.Contains(s, "wireguard"):
		return KindWireGuard
	case strings.Contains(s, "openvpn"):
		return KindOpenVPN
	case strings.Contains(s, "windows firewall") || strings.Contains(s, "mpssvc") || strings.Contains(s, "windows defender firewall"):
		return KindWinFW
	case strings.Contains(s, "microsoft") || strings.Contains(s, "windows"):
		return KindMicrosoft
	}
	return KindOther
}

func normGUID(s string) string { return strings.ToLower(strings.Trim(s, "{} ")) }

// Summarize builds the summary. Filters without a provider are grouped
// under a pseudo-provider; providers are sorted by kind importance, then by
// filter count.
func Summarize(provs []ProviderRec, subs []SublayerRec, filters []FilterRec) *WFPSummary {
	idx := map[string]*ProviderInfo{}
	var order []*ProviderInfo
	get := func(key string) *ProviderInfo {
		k := normGUID(key)
		if p := idx[k]; p != nil {
			return p
		}
		p := &ProviderInfo{Key: k, Name: "(unknown provider " + k + ")", Kind: KindOther}
		if k == "" {
			p.Name, p.Kind = "(filters without a provider)", KindNone
		}
		idx[k] = p
		order = append(order, p)
		return p
	}
	for _, pr := range provs {
		p := get(pr.Key)
		p.Name = pr.Name
		p.ServiceName = pr.ServiceName
		p.Persistent, p.Disabled = pr.Persistent, pr.Disabled
		p.Kind = Classify(pr.Key, pr.Name, pr.Description)
	}
	s := &WFPSummary{TotalSublayers: len(subs), TotalFilters: len(filters)}
	var hardLoop []FilterRec
	for _, sl := range subs {
		if sl.Provider == "" {
			continue
		}
		p := get(sl.Provider)
		p.Sublayers++
	}
	for _, f := range filters {
		p := get(f.Provider)
		p.Filters++
		if f.Persistent {
			p.PersistentF++
		}
		if f.BootTime {
			p.BootTimeF++
		}
		switch f.Action {
		case ActBlock:
			p.Block++
		case ActPermit:
			p.Permit++
			if f.Hard {
				p.HardPermit++
				if f.LoopbackConnect && p.Kind != KindCluckify {
					hardLoop = append(hardLoop, f)
				}
			}
		default:
			p.Other++
		}
	}
	rank := map[Kind]int{KindCluckify: 0, KindProtonVPN: 1, KindWireGuard: 2, KindOpenVPN: 3, KindWinFW: 4, KindOther: 5, KindMicrosoft: 6, KindNone: 7}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if rank[a.Kind] != rank[b.Kind] {
			return rank[a.Kind] < rank[b.Kind]
		}
		return a.Filters > b.Filters
	})
	seen := map[string]bool{}
	for _, f := range hardLoop {
		n := f.Name
		if n == "" {
			n = "(unnamed filter)"
		}
		n += " (" + get(f.Provider).Name + ")"
		if !seen[n] {
			seen[n] = true
			s.HardLoopback = append(s.HardLoopback, n)
		}
	}
	sort.Strings(s.HardLoopback)
	for _, p := range order {
		if p.Kind == KindCluckify {
			s.CluckifyObjects += 1 + p.Sublayers + p.Filters
		}
		s.Providers = append(s.Providers, *p)
	}
	return s
}

// AppStatus is one blocked program as the service sees it.
type AppStatus struct {
	Path     string    `json:"path"`
	AppID    string    `json:"appId"`
	Applied  time.Time `json:"applied"`
	Expected int       `json:"expected"`
	Present  int       `json:"present"`
	Disabled int       `json:"disabled"`
	// Stage E: "" = block, "proxy" = bound to Endpoint.
	Kind            string `json:"kind,omitempty"`
	Endpoint        string `json:"endpoint,omitempty"`
	IdentityChanged bool   `json:"identityChanged,omitempty"`
}

// knownRedirectors are programs with their own network drivers that take
// over other programs' connections (proxy forcing, download managers,
// packet diverters). Measured on Windows (2026-12-18): with Proxifier
// running, a program locked to a CLUCKIFY port still reached the internet
// directly – Proxifier's driver took the connection before CLUCKIFY's soft
// WFP blocks were consulted. CLUCKIFY never changes other software, so it
// detects and reports this instead.
var knownRedirectors = []string{"proxifier", "windivert", "adguard", "internet download manager", "netfilter", "netlimiter", "glasswire"}

// redirectorImages maps a redirecting provider to the program that does the
// redirecting. Its WFP filters can stay registered after the program is
// closed (seen with Proxifier); the bypass was measured with it RUNNING.
// So only a running program counts as active. Providers without a
// known program (WinDivert, NetFilter SDK) count as active while they have
// filters (they only have filters while in use).
var redirectorImages = map[string][]string{
	"proxifier":                 {"proxifier.exe"},
	"internet download manager": {"idman.exe"},
	"adguard":                   {"adguard.exe", "adguardsvc.exe"},
	"netlimiter":                {"nlclientapp.exe", "nlsvc.exe"},
	"glasswire":                 {"glasswire.exe", "gwctlsrv.exe"},
}

// RedirectorsRunning is Redirectors refined by the running programs
// (lower-case image names): a provider whose program is not running is
// reported idle even if its filters are still registered.
func (w *WFPSummary) RedirectorsRunning(running map[string]bool) (active, idle []string) {
	a, i := w.Redirectors()
	idle = i
	for _, name := range a {
		imgs := imagesFor(name)
		if len(imgs) == 0 {
			active = append(active, name)
			continue
		}
		on := false
		for _, img := range imgs {
			on = on || running[img]
		}
		if on {
			active = append(active, name)
		} else {
			idle = append(idle, name)
		}
	}
	return active, idle
}

func imagesFor(provider string) []string {
	n := strings.ToLower(provider)
	for k, v := range redirectorImages {
		if strings.Contains(n, k) {
			return v
		}
	}
	return nil
}

// Redirectors returns the WFP providers of software that can redirect
// other programs' connections, and whether each has filters right now.
func (w *WFPSummary) Redirectors() (active, idle []string) {
	if w == nil {
		return nil, nil
	}
	seen := map[string]bool{}
	for _, p := range w.Providers {
		n := strings.ToLower(p.Name)
		for _, r := range knownRedirectors {
			if strings.Contains(n, r) && !seen[p.Name] {
				seen[p.Name] = true
				if p.Filters > 0 {
					active = append(active, p.Name)
				} else {
					idle = append(idle, p.Name)
				}
			}
		}
	}
	return active, idle
}
