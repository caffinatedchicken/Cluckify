//go:build windows

// Package wfpread reads the Windows Filtering Platform state. It is strictly
// read-only: it opens a *dynamic* WFP session (anything added in it would be
// removed when it closes – and nothing is added) and only enumerates
// providers, sublayers and filters. It is used by cluckify-svc and
// cluckify-recover only; the portable Cluckify.exe never imports it.
package wfpread

import (
	"fmt"
	"strings"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Raw holds every object found, for the recovery tool's detailed listing.
type Raw struct {
	Providers []*wf.Provider
	Sublayers []*wf.Sublayer
	Rules     []*wf.Rule
}

// Read enumerates WFP. It requires administrator or SYSTEM rights.
func Read() (*Raw, error) {
	s, err := wf.New(&wf.Options{
		Name:        "CLUCKIFY read-only status",
		Description: "Enumerates WFP objects; never adds or changes anything",
		Dynamic:     true,
	})
	if err != nil {
		return nil, fmt.Errorf("open WFP session: %w", err)
	}
	defer s.Close()
	var r Raw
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

// Key returns the canonical string form of a provider ID ("" for none).
func Key(id wf.ProviderID) string {
	if id == (wf.ProviderID{}) {
		return ""
	}
	return strings.ToLower(strings.Trim(windows.GUID(id).String(), "{}"))
}

// IsCluckify reports whether a provider ID is CLUCKIFY's own.
func IsCluckify(id wf.ProviderID) bool { return Key(id) == svcproto.ProviderKey }

// Summary converts raw objects to the protocol summary.
func (r *Raw) Summary() *svcproto.WFPSummary {
	provs := make([]svcproto.ProviderRec, 0, len(r.Providers))
	for _, p := range r.Providers {
		provs = append(provs, svcproto.ProviderRec{Key: Key(p.ID), Name: p.Name, Description: p.Description,
			ServiceName: p.ServiceName, Persistent: p.Persistent, Disabled: p.Disabled})
	}
	subs := make([]svcproto.SublayerRec, 0, len(r.Sublayers))
	for _, sl := range r.Sublayers {
		subs = append(subs, svcproto.SublayerRec{Key: strings.ToLower(windows.GUID(sl.ID).String()), Provider: Key(sl.Provider)})
	}
	fs := make([]svcproto.FilterRec, 0, len(r.Rules))
	for _, ru := range r.Rules {
		a := svcproto.ActOther
		switch ru.Action {
		case wf.ActionBlock:
			a = svcproto.ActBlock
		case wf.ActionPermit:
			a = svcproto.ActPermit
		}
		fr := svcproto.FilterRec{Provider: Key(ru.Provider), Action: a, Hard: ru.HardAction,
			Persistent: ru.Persistent, BootTime: ru.BootTime}
		if a == svcproto.ActPermit && loopbackConnect(ru) {
			fr.LoopbackConnect, fr.Name = true, ru.Name
		}
		fs = append(fs, fr)
	}
	return svcproto.Summarize(provs, subs, fs)
}

// Status builds a full status (WFP + Windows Firewall), never failing as a
// whole: errors are listed in the result.
func Status(version string) *svcproto.Status {
	st, _ := StatusRaw(version)
	return st
}

// StatusRaw is Status plus the raw objects (nil if enumeration failed).
func StatusRaw(version string) (*svcproto.Status, *Raw) {
	st := &svcproto.Status{ServiceVersion: version, Time: time.Now().UTC()}
	t0 := time.Now()
	raw, err := Read()
	if err != nil {
		st.Errors = append(st.Errors, err.Error())
	} else {
		st.WFP = raw.Summary()
		st.WFP.EnumeratedIn = time.Since(t0)
	}
	st.Firewall = FirewallState()
	return st, raw
}

// FirewallState reads the local Windows Firewall policy (Group Policy may
// override it; the effective state is shown by "netsh advfirewall show
// allprofiles").
func FirewallState() svcproto.FirewallState {
	read := func(profile string) *bool {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE,
			`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`+profile, registry.QUERY_VALUE)
		if err != nil {
			return nil
		}
		defer k.Close()
		v, _, err := k.GetIntegerValue("EnableFirewall")
		if err != nil {
			return nil
		}
		b := v != 0
		return &b
	}
	return svcproto.FirewallState{Domain: read("DomainProfile"), Private: read("StandardProfile"), Public: read("PublicProfile")}
}

// loopbackConnect reports whether a rule at the ALE connect layers matches
// loopback traffic: the loopback condition flag, or a remote address in
// 127.0.0.0/8 or ::1.
func loopbackConnect(ru *wf.Rule) bool {
	if ru.Layer != wf.LayerALEAuthConnectV4 && ru.Layer != wf.LayerALEAuthConnectV6 {
		return false
	}
	for _, m := range ru.Conditions {
		switch m.Field {
		case wf.FieldFlags:
			if f, ok := m.Value.(wf.ConditionFlag); ok && f&wf.ConditionFlagIsLoopback != 0 {
				return true
			}
		case wf.FieldIPRemoteAddress:
			v := fmt.Sprint(m.Value)
			if strings.HasPrefix(v, "127.") || v == "::1" || strings.HasPrefix(v, "::1/") {
				return true
			}
		}
	}
	return false
}
