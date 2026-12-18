//go:build windows

// Package wfpwrite makes CLUCKIFY's WFP changes. Stage B: only the canary
// rule set (see package canary). Every change runs in one WFP transaction –
// either all of it takes effect or none – and only objects owned by the
// CLUCKIFY provider are ever added or deleted. It never creates hard permits
// and never touches another provider's objects.
//
// Imported only by cluckify-svc and cluckify-recover, never by Cluckify.exe.
package wfpwrite

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/canary"
	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/caffinatedchicken/Cluckify/internal/wfpread"
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

func guid(s string) windows.GUID {
	g, err := windows.GUIDFromString("{" + s + "}")
	if err != nil {
		panic("bad built-in GUID " + s)
	}
	return g
}

// ProviderID is CLUCKIFY's provider.
func ProviderID() wf.ProviderID { return wf.ProviderID(guid(svcproto.ProviderKey)) }

// SublayerID is CLUCKIFY's sublayer.
func SublayerID() wf.SublayerID { return wf.SublayerID(guid(canary.SublayerKey)) }

// ---------------------------------------------------------------- app IDs

// NTAppID computes the WFP application ID (lower-case NT device path) of a
// path without opening it, so it also works for the non-existent canary.
// Windows' own FwpmGetAppIdFromFileName0 needs the file to exist.
func NTAppID(path string) (string, error) {
	path = filepath.Clean(path)
	vol := filepath.VolumeName(path)
	if len(vol) != 2 || vol[1] != ':' {
		return "", fmt.Errorf("%s: only drive-letter paths are supported", path)
	}
	name, _ := windows.UTF16PtrFromString(vol)
	buf := make([]uint16, 1024)
	if _, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf))); err != nil {
		return "", fmt.Errorf("QueryDosDevice(%s): %w", vol, err)
	}
	dev := windows.UTF16ToString(buf)
	if !strings.HasPrefix(dev, `\Device\`) {
		// A SUBST drive or similar: refuse rather than guess.
		return "", fmt.Errorf("drive %s maps to %q, not a device – refusing", vol, dev)
	}
	return strings.ToLower(dev + path[len(vol):]), nil
}

// VerifyAppIDMethod checks NTAppID against Windows' own result for an
// existing file on the same volume. Callers must not use NTAppID for a rule
// unless this passes.
func VerifyAppIDMethod(existing string) error {
	mine, err := NTAppID(existing)
	if err != nil {
		return err
	}
	theirs, err := wf.AppID(existing)
	if err != nil {
		return fmt.Errorf("FwpmGetAppIdFromFileName0(%s): %w", existing, err)
	}
	if !strings.EqualFold(mine, theirs) {
		return fmt.Errorf("app-ID method mismatch: computed %q, Windows says %q – refusing to create rules", mine, theirs)
	}
	return nil
}

// CanaryAppID returns the canary path and app ID after verifying that the
// file does not exist and that the app-ID method matches Windows'.
func CanaryAppID(installDir, existingOnSameVolume string) (path, appID string, err error) {
	path = canary.Path(installDir)
	if _, err := os.Lstat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		return "", "", fmt.Errorf("canary path %s exists or cannot be checked (%v) – refusing", path, err)
	}
	if !strings.EqualFold(filepath.VolumeName(path), filepath.VolumeName(existingOnSameVolume)) {
		return "", "", errors.New("canary and reference file are on different volumes")
	}
	if err := VerifyAppIDMethod(existingOnSameVolume); err != nil {
		return "", "", err
	}
	appID, err = NTAppID(path)
	return path, appID, err
}

// ---------------------------------------------------------------- reading

// Owned returns the CLUCKIFY-owned filters from raw in canary form.
func Owned(raw *wfpread.Raw) []canary.Filter {
	var out []canary.Filter
	for _, r := range raw.Rules {
		if !wfpread.IsCluckify(r.Provider) {
			continue
		}
		f := canary.Filter{
			Key:        key(windows.GUID(r.ID)),
			Layer:      r.Layer.String(),
			Hard:       r.HardAction,
			Persistent: r.Persistent,
			BootTime:   r.BootTime,
			Disabled:   r.Disabled,
			Action:     "other",
		}
		switch r.Action {
		case wf.ActionBlock:
			f.Action = "block"
		case wf.ActionPermit:
			f.Action = "permit"
		}
		for _, c := range r.Conditions {
			f.Conds = append(f.Conds, canary.Cond{Field: c.Field.String(), Op: c.Op.String(), Value: fmt.Sprint(c.Value)})
		}
		out = append(out, f)
	}
	return out
}

func key(g windows.GUID) string { return strings.ToLower(strings.Trim(g.String(), "{}")) }

// ---------------------------------------------------------------- writing

func ruleFor(spec canary.FilterSpec, appID string) *wf.Rule {
	layer := map[string]wf.LayerID{
		canary.LayerConnectV4: wf.LayerALEAuthConnectV4,
		canary.LayerConnectV6: wf.LayerALEAuthConnectV6,
		canary.LayerRecvV4:    wf.LayerALEAuthRecvAcceptV4,
		canary.LayerRecvV6:    wf.LayerALEAuthRecvAcceptV6,
	}[spec.Layer]
	r := &wf.Rule{
		ID:          wf.RuleID(guid(spec.Key)),
		Name:        "CLUCKIFY canary (stage B)",
		Description: "Blocks only the non-existent test executable " + canary.FileName + "; affects no real application",
		Layer:       layer,
		Sublayer:    SublayerID(),
		Weight:      1,
		Conditions:  []*wf.Match{{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: appID}},
		Action:      wf.ActionBlock,
		Persistent:  spec.Persistent,
		BootTime:    spec.BootTime,
		Provider:    ProviderID(),
		// HardAction is never set: CLUCKIFY never overrides other software.
	}
	if spec.Permit {
		// Proxy binding (stage E): the one destination the program may
		// reach – TCP to its loopback endpoint. Higher weight than the
		// program's blocks in CLUCKIFY's sublayer; a soft permit, so blocks
		// of other software in other sublayers still win.
		addr, port, err := splitEndpoint(spec.Remote)
		if err != nil {
			panic("permit without a valid endpoint: " + spec.Remote) // ValidateEndpoint ran before
		}
		r.Weight = 10
		r.Action = wf.ActionPermit
		r.Conditions = append(r.Conditions,
			&wf.Match{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: addr},
			&wf.Match{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: port},
			&wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: wf.IPProtoTCP})
	}
	return r
}

func splitEndpoint(ep string) (netip.Addr, uint16, error) {
	ap, err := netip.ParseAddrPort(ep)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	if !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return netip.Addr{}, 0, fmt.Errorf("%s is not a loopback endpoint", ep)
	}
	return ap.Addr(), ap.Port(), nil
}

func provider(persistent bool) *wf.Provider {
	p := &wf.Provider{
		ID:          ProviderID(),
		Name:        "CLUCKIFY",
		Description: "CLUCKIFY privacy suite – owns all CLUCKIFY WFP objects",
		Persistent:  persistent,
	}
	// No ServiceName, deliberately. Verified on Windows (stage B, 2026-12-17):
	// with the provider linked to CluckifyService, setting the service to
	// "disabled" makes BFE disable the provider and all its persistent filters
	// immediately; the flag survives re-enabling the service and a reboot.
	// Strict Lockdown must only be unlocked by a deliberate, logged action
	// (canary remove / cluckify-recover), never as a side effect of a service
	// start-type change (e.g. by a "tuning" tool).
	_ = persistent
	return p
}

func sublayer(persistent bool) *wf.Sublayer {
	return &wf.Sublayer{
		ID:          SublayerID(),
		Name:        "CLUCKIFY",
		Description: "CLUCKIFY filters",
		Persistent:  persistent,
		Provider:    ProviderID(),
		Weight:      0x100,
	}
}

// txWait bounds how long we wait for another session's transaction.
const txWait = 10 * time.Second

func inTx(s *wf.Session, f func() error) error {
	tx, err := s.BeginTransaction()
	if err != nil {
		return fmt.Errorf("begin WFP transaction: %w", err)
	}
	defer tx.Abort() // no-op after a successful commit
	if err := f(); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit WFP transaction: %w", err)
	}
	return nil
}

// SafeSession is the service's dynamic WFP session for Safe Recovery. The
// Safe canary and the stage-C program blocks live in it; WFP deletes all of
// it when the session closes – including when the service process dies.
type SafeSession struct {
	s    *wf.Session
	base bool // provider and sublayer added
}

// OpenSafe opens an empty dynamic session.
func OpenSafe() (*SafeSession, error) {
	s, err := wf.New(&wf.Options{
		Name:        "CLUCKIFY Safe Recovery",
		Description: "Dynamic session: everything in it disappears when cluckify-svc stops",
		Dynamic:     true,

		TransactionStartTimeout: txWait,
	})
	if err != nil {
		return nil, fmt.Errorf("open dynamic WFP session: %w", err)
	}
	return &SafeSession{s: s}, nil
}

// change runs f in one transaction, adding provider and sublayer first when
// they are not there yet. Nothing changes if any step fails.
func (ss *SafeSession) change(f func() error) error {
	if ss == nil || ss.s == nil {
		return errors.New("Safe Recovery session is closed")
	}
	// The emergency tool may have deleted our provider and sublayer while
	// the session stayed open; then they must be added again, or every
	// new filter would fail with a missing sublayer.
	if ss.base {
		if present, err := ss.sublayerPresent(); err == nil && !present {
			ss.base = false
		}
	}
	added := false
	err := inTx(ss.s, func() error {
		if !ss.base {
			if err := ss.s.AddProvider(provider(false)); err != nil {
				return fmt.Errorf("add provider: %w", err)
			}
			if err := ss.s.AddSublayer(sublayer(false)); err != nil {
				return fmt.Errorf("add sublayer: %w", err)
			}
			added = true
		}
		return f()
	})
	if err == nil && added {
		ss.base = true
	}
	return err
}

func (ss *SafeSession) sublayerPresent() (bool, error) {
	sls, err := ss.s.Sublayers(ProviderID())
	if err != nil {
		return false, err
	}
	for _, sl := range sls {
		if sl.ID == SublayerID() {
			return true, nil
		}
	}
	return false, nil
}

// AddCanary adds the two Safe canary filters.
func (ss *SafeSession) AddCanary(appID string) error {
	return ss.change(func() error {
		for _, sp := range canary.Expected(canary.ModeSafe) {
			if err := ss.s.AddRule(ruleFor(sp, appID)); err != nil {
				return fmt.Errorf("add filter %s: %w", sp.Key, err)
			}
		}
		return nil
	})
}

// AddApp adds a program rule's filters (block or proxy binding) in one
// transaction.
func (ss *SafeSession) AddApp(appID string, specs []canary.FilterSpec, proxy bool) error {
	return ss.change(func() error {
		for _, sp := range specs {
			r := ruleFor(sp, appID)
			nameRule(r, sp, false, proxy)
			if err := ss.s.AddRule(r); err != nil {
				return fmt.Errorf("add filter %s (%s): %w", sp.Key, sp.Layer, err)
			}
		}
		return nil
	})
}

// nameRule names a program rule's filter for --list and other tools.
func nameRule(r *wf.Rule, sp canary.FilterSpec, strict, proxy bool) {
	pol := "Safe Recovery"
	if strict {
		pol = "Strict Lockdown, stage D"
	}
	switch {
	case sp.Permit:
		r.Name = "CLUCKIFY proxy binding – permit " + sp.Remote + " (" + pol + ")"
		r.Description = "Allows the bound program only TCP to its CLUCKIFY endpoint " + sp.Remote
	case proxy:
		r.Name = "CLUCKIFY proxy binding – block (" + pol + ")"
		r.Description = "Blocks everything else of the bound program (direct internet, LAN, DNS, UDP, other endpoints)"
	default:
		r.Name = "CLUCKIFY program block (" + pol + ")"
		r.Description = "Blocks the program chosen by the user (" + pol + ")"
	}
}

// RemoveApp removes a program rule's filters in one transaction.
func (ss *SafeSession) RemoveApp(appID string, specs []canary.FilterSpec) error {
	return ss.change(func() error {
		for _, sp := range specs {
			if err := ss.s.DeleteRule(wf.RuleID(guid(sp.Key))); err != nil {
				return fmt.Errorf("delete filter %s: %w", sp.Key, err)
			}
		}
		return nil
	})
}

// Close ends the dynamic session, which removes everything in it.
func (ss *SafeSession) Close() error {
	if ss == nil || ss.s == nil {
		return nil
	}
	err := ss.s.Close()
	ss.s = nil
	return err
}

// AppIDOf returns Windows' own app ID for an existing program file.
func AppIDOf(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	id, err := wf.AppID(path)
	if err != nil {
		return "", fmt.Errorf("FwpmGetAppIdFromFileName0(%s): %w", path, err)
	}
	return strings.ToLower(id), nil
}

// ApplyStrictSet replaces ALL of CLUCKIFY's objects with the given Strict
// Lockdown set (canary and/or program blocks, persistent + boot-time) in one
// transaction: either the complete new set is in place, or nothing changed
// and the previous set is still enforced. An empty set removes every
// CLUCKIFY object (unlock). Used for applying, unblocking and repair.
// Only CLUCKIFY-owned objects are deleted; other providers are never touched.
func ApplyStrictSet(set []canary.Bound) error {
	for _, b := range set {
		if !b.Spec.Persistent && !b.Spec.BootTime {
			return fmt.Errorf("filter %s is not persistent or boot-time – refusing", b.Spec.Key)
		}
		if b.AppID == "" {
			return fmt.Errorf("filter %s has no app ID – refusing (it would be system-wide)", b.Spec.Key)
		}
	}
	s, err := wf.New(&wf.Options{Name: "CLUCKIFY Strict Lockdown", Description: "Adds persistent CLUCKIFY objects", TransactionStartTimeout: txWait})
	if err != nil {
		return fmt.Errorf("open WFP session: %w", err)
	}
	defer s.Close()
	raw, err := readIn(s)
	if err != nil {
		return err
	}
	return inTx(s, func() error {
		if err := deleteOwned(s, raw, nil); err != nil {
			return err
		}
		if len(set) == 0 {
			return nil
		}
		if err := s.AddProvider(provider(true)); err != nil {
			return fmt.Errorf("add provider: %w", err)
		}
		if err := s.AddSublayer(sublayer(true)); err != nil {
			return fmt.Errorf("add sublayer: %w", err)
		}
		for _, b := range set {
			r := ruleFor(b.Spec, b.AppID)
			if b.App {
				nameRule(r, b.Spec, true, b.Proxy)
			}
			if err := s.AddRule(r); err != nil {
				return fmt.Errorf("add filter %s (persistent=%v boot-time=%v): %w", b.Spec.Key, b.Spec.Persistent, b.Spec.BootTime, err)
			}
		}
		return nil
	})
}

func readIn(s *wf.Session) (*wfpread.Raw, error) {
	var r wfpread.Raw
	var err error
	if r.Providers, err = s.Providers(); err != nil {
		return nil, fmt.Errorf("enumerate providers: %w", err)
	}
	if r.Sublayers, err = s.Sublayers(); err != nil {
		return nil, fmt.Errorf("enumerate sublayers: %w", err)
	}
	if r.Rules, err = s.Rules(); err != nil {
		return nil, fmt.Errorf("enumerate filters: %w", err)
	}
	return &r, nil
}

// Object is one object RemoveOwned would delete / deleted.
type Object struct {
	Kind string // "filter", "sublayer", "provider"
	Key  string
	Name string
}

// Plan lists the CLUCKIFY-owned objects in deletion order (filters, then
// sublayers, then the provider). Nothing else is ever included.
func Plan(raw *wfpread.Raw) []Object {
	var out []Object
	for _, r := range raw.Rules {
		if wfpread.IsCluckify(r.Provider) {
			out = append(out, Object{"filter", key(windows.GUID(r.ID)), r.Name})
		}
	}
	for _, sl := range raw.Sublayers {
		if wfpread.IsCluckify(sl.Provider) {
			out = append(out, Object{"sublayer", key(windows.GUID(sl.ID)), sl.Name})
		}
	}
	for _, p := range raw.Providers {
		if wfpread.IsCluckify(p.ID) {
			out = append(out, Object{"provider", key(windows.GUID(p.ID)), p.Name})
		}
	}
	return out
}

func deleteOwned(s *wf.Session, raw *wfpread.Raw, done *[]Object) error {
	for _, o := range Plan(raw) {
		var err error
		switch o.Kind {
		case "filter":
			err = s.DeleteRule(wf.RuleID(guid(o.Key)))
		case "sublayer":
			err = s.DeleteSublayer(wf.SublayerID(guid(o.Key)))
		case "provider":
			err = s.DeleteProvider(wf.ProviderID(guid(o.Key)))
		}
		if err != nil {
			return fmt.Errorf("delete %s %s: %w", o.Kind, o.Key, err)
		}
		if done != nil {
			*done = append(*done, o)
		}
	}
	return nil
}

// RemoveOwned deletes every CLUCKIFY-owned object in one transaction. It
// works without the service. On error nothing is deleted (the transaction is
// aborted) and the error names the object that failed.
func RemoveOwned() ([]Object, error) {
	s, err := wf.New(&wf.Options{Name: "CLUCKIFY recovery", Description: "Removes only CLUCKIFY-owned WFP objects", TransactionStartTimeout: txWait})
	if err != nil {
		return nil, fmt.Errorf("open WFP session: %w", err)
	}
	defer s.Close()
	raw, err := readIn(s)
	if err != nil {
		return nil, err
	}
	var done []Object
	err = inTx(s, func() error { return deleteOwned(s, raw, &done) })
	if err != nil {
		return nil, err
	}
	return done, nil
}

// Live implements canary.WFP against the real Windows Filtering Platform.
type Live struct{}

// Owned counts CLUCKIFY-owned objects.
func (Live) Owned() (int, error) {
	raw, err := wfpread.Read()
	if err != nil {
		return 0, err
	}
	return len(Plan(raw)), nil
}

// Remove deletes them in one transaction.
func (Live) Remove() (int, error) {
	done, err := RemoveOwned()
	return len(done), err
}

// DeleteOneStrictAppFilter deletes one persistent CLUCKIFY Strict Lockdown
// program-block filter and nothing else – the journal is not touched. Test
// use only (cluckify-recover --tamper-test): it simulates unauthorized
// software removing a rule, so the service's integrity check can be
// verified on real Windows.
func DeleteOneStrictAppFilter() (string, error) {
	s, err := wf.New(&wf.Options{Name: "CLUCKIFY tamper test", Description: "Deletes one CLUCKIFY filter to test the integrity check", TransactionStartTimeout: txWait})
	if err != nil {
		return "", fmt.Errorf("open WFP session: %w", err)
	}
	defer s.Close()
	rules, err := s.Rules()
	if err != nil {
		return "", fmt.Errorf("enumerate filters: %w", err)
	}
	for _, r := range rules {
		// A block, never the permit: a missing block is the real gap.
		if !wfpread.IsCluckify(r.Provider) || !r.Persistent || !strings.Contains(r.Name, "Strict Lockdown") || r.Action != wf.ActionBlock {
			continue
		}
		k := key(windows.GUID(r.ID))
		if err := s.DeleteRule(r.ID); err != nil {
			return k, fmt.Errorf("delete filter %s: %w", k, err)
		}
		return k, nil
	}
	return "", errors.New("no CLUCKIFY Strict Lockdown program-block filter found – block a program with --strict first")
}
