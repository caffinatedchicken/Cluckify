package canary

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Stage E: proxy bindings. A bound program may reach exactly one
// destination – its CLUCKIFY endpoint on loopback, over TCP. Everything else
// is blocked by WFP: other loopback ports (other endpoints), the internet,
// the local network, IPv4 and IPv6, TCP and UDP (so direct DNS and QUIC
// too), inbound connections. The proxy additionally refuses the program on
// any other endpoint, because a VPN's hard permits can open loopback.
//
// This is enforcement, not routing: the program must be configured to use
// its endpoint (SOCKS5/HTTP). If it is not, or the endpoint is down, it has
// no network access – never a silent fallback to a direct connection.

// Condition field names as read back from WFP.
const (
	FieldRemoteAddr = "IP_REMOTE_ADDRESS"
	FieldRemotePort = "IP_REMOTE_PORT"
	FieldProtocol   = "IP_PROTOCOL"
	protoTCP        = "6"
)

// ValidateEndpoint checks a proxy endpoint address and returns its
// canonical form. Only loopback is allowed: CLUCKIFY endpoints a program is
// bound to must never be reachable from the network.
func ValidateEndpoint(ep string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(ep))
	if err != nil {
		return "", fmt.Errorf("endpoint %q: %v (use 127.0.0.1:port)", ep, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() || (ip.Is4() && ip != netip.MustParseAddr("127.0.0.1")) || ip.Zone() != "" {
		return "", fmt.Errorf("endpoint %q: only 127.0.0.1 or ::1 is allowed", ep)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("endpoint %q: invalid port", ep)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(n)), nil
}

func endpointParts(ep string) (addr netip.Addr, port string, v6 bool) {
	host, p, err := net.SplitHostPort(ep)
	if err != nil {
		return netip.Addr{}, "", false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, "", false
	}
	return a, p, a.Is6()
}

// ProxyKeys returns the filters of a proxy binding: four blocks (connect
// and accept, IPv4 and IPv6) and one permit for TCP to the endpoint, plus –
// under Strict Lockdown – two boot-time connect blocks. The permit has a
// higher weight than the blocks in CLUCKIFY's sublayer, so within that
// sublayer it wins only for exactly its destination; other software's
// blocks in other sublayers still apply. Keys include the endpoint, so a
// re-bind to another endpoint can never leave the old permit behind.
func ProxyKeys(appID, endpoint string, strict bool) []FilterSpec {
	ns := "cluckify-proxy|" + endpoint
	if strict {
		ns = "cluckify-proxy-strict|" + endpoint
	}
	key := func(kind, layer string) string { return nameKey(ns+"|"+kind, appID, layer) }
	_, _, v6 := endpointParts(endpoint)
	permitLayer := LayerConnectV4
	if v6 {
		permitLayer = LayerConnectV6
	}
	out := []FilterSpec{
		{Key: key("b", LayerConnectV4), Layer: LayerConnectV4, Persistent: strict},
		{Key: key("b", LayerConnectV6), Layer: LayerConnectV6, Persistent: strict},
		{Key: key("b", LayerRecvV4), Layer: LayerRecvV4, Persistent: strict},
		{Key: key("b", LayerRecvV6), Layer: LayerRecvV6, Persistent: strict},
		{Key: key("p", permitLayer), Layer: permitLayer, Persistent: strict, Permit: true, Remote: endpoint},
	}
	if strict {
		out = append(out,
			FilterSpec{Key: key("boot", LayerConnectV4), Layer: LayerConnectV4, BootTime: true},
			FilterSpec{Key: key("boot", LayerConnectV6), Layer: LayerConnectV6, BootTime: true})
	}
	return out
}

// Bindings returns appID → endpoint for the journal's proxy bindings.
func Bindings(j *Journal) map[string]string {
	m := map[string]string{}
	for _, a := range j.Apps {
		if a.Kind == KindProxy {
			m[strings.ToLower(a.AppID)] = a.Endpoint
		}
	}
	return m
}

// Scope checks every CLUCKIFY filter against the journal: blocks may only
// match the canary or a chosen program (exactly one app-ID condition);
// permits may only exist for a proxy binding and must allow exactly TCP to
// that binding's endpoint and nothing else. An empty result means no filter
// can affect other programs or open anything beyond the endpoint.
func Scope(j *Journal, canaryAppID string, fs []Filter) []string {
	return scope(fs, AllowedIDs(j, canaryAppID), Bindings(j))
}

func scope(fs []Filter, ids []string, permits map[string]string) []string {
	var blocks, others []Filter
	for _, f := range fs {
		if f.Action == "permit" {
			others = append(others, f)
		} else {
			blocks = append(blocks, f)
		}
	}
	out := ScopeProblems(blocks, ids...)
	for _, f := range others {
		out = append(out, permitProblems(f, permits)...)
	}
	return out
}

func permitProblems(f Filter, permits map[string]string) []string {
	id := f.Key
	var out []string
	if f.Hard {
		out = append(out, fmt.Sprintf("filter %s: hard permit (never allowed – it could override other software's blocks)", id))
	}
	if f.Layer != LayerConnectV4 && f.Layer != LayerConnectV6 {
		out = append(out, fmt.Sprintf("filter %s: permit on layer %s (only ALE connect is allowed)", id, f.Layer))
	}
	got := map[string]string{}
	for _, c := range f.Conds {
		if c.Op != "==" {
			out = append(out, fmt.Sprintf("filter %s: condition %s %s %q (only == is allowed)", id, c.Field, c.Op, c.Value))
			continue
		}
		if _, dup := got[c.Field]; dup {
			out = append(out, fmt.Sprintf("filter %s: condition %s given twice", id, c.Field))
		}
		got[c.Field] = c.Value
	}
	if len(f.Conds) != 4 {
		out = append(out, fmt.Sprintf("filter %s: permit with %d conditions (exactly app ID, remote address, remote port and TCP required)", id, len(f.Conds)))
		return out
	}
	appID := strings.ToLower(got[FieldAppID])
	ep, ok := permits[appID]
	if !ok {
		return append(out, fmt.Sprintf("filter %s: permit for %q, which has no proxy binding", id, got[FieldAppID]))
	}
	addr, port, v6 := endpointParts(ep)
	if got[FieldRemoteAddr] != addr.String() || got[FieldRemotePort] != port || got[FieldProtocol] != protoTCP {
		out = append(out, fmt.Sprintf("filter %s: permit allows %s:%s proto %s, binding is TCP %s", id, got[FieldRemoteAddr], got[FieldRemotePort], got[FieldProtocol], ep))
	}
	if (f.Layer == LayerConnectV6) != v6 {
		out = append(out, fmt.Sprintf("filter %s: permit on %s does not match the endpoint's address family", id, f.Layer))
	}
	return out
}

// Identity records a program file's identity (SHA-256, size, modification
// time) for a proxy binding.
func Identity(path string) (sum string, size int64, mod time.Time, err error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", 0, time.Time{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, time.Time{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", 0, time.Time{}, err
	}
	return hex.EncodeToString(h.Sum(nil)), st.Size(), st.ModTime().UTC(), nil
}

// IdentityChanged reports whether the program file of a bound rule differs
// from the one that was bound. The file is only hashed again when its size
// or modification time changed, so the periodic check stays cheap. A
// missing file counts as changed.
func IdentityChanged(a AppRule) (changed bool, why string) {
	if a.Kind != KindProxy || a.SHA256 == "" {
		return false, ""
	}
	st, err := os.Stat(a.Path)
	if err != nil {
		return true, "program file cannot be read: " + err.Error()
	}
	if st.Size() == a.Size && st.ModTime().UTC().Equal(a.ModTime) {
		return false, ""
	}
	sum, _, _, err := Identity(a.Path)
	if err != nil {
		return true, "program file cannot be read: " + err.Error()
	}
	if sum != a.SHA256 {
		return true, "program file changed since it was bound (SHA-256 " + short(a.SHA256) + " → " + short(sum) + ")"
	}
	return false, ""
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// identityStillApplies is the clause of an identity warning that stops
// being true once the binding is removed.
const identityStillApplies = "the binding still applies to this path; bind again to confirm the new file, or unbind"

// IdentityWarning is the integrity warning for a bound program whose file
// changed (name = file name, why = what changed).
func IdentityWarning(name, endpoint, why string) string {
	return "Proxy binding " + name + " → " + endpoint + ": " + why + " – " + identityStillApplies
}

// MarkBindingRemoved rewrites an unacknowledged identity warning for the
// program at path after its binding was removed, so the warning no longer
// claims the binding still applies. Other warnings are returned unchanged.
func MarkBindingRemoved(tamper, path string) string {
	name := path
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		name = path[i+1:]
	}
	if !strings.HasPrefix(tamper, "Proxy binding "+name+" → ") || !strings.Contains(tamper, identityStillApplies) {
		return tamper
	}
	return strings.Replace(tamper, identityStillApplies, "the binding has since been removed", 1)
}
