package proxy

import (
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/caffinatedchicken/Cluckify/internal/rules"
)

// Guard is the user-mode CLUCKGUARD policy of an endpoint's profile. It is
// evaluated before rules and blocklists, so no allow rule can widen it.
type Guard struct {
	Ports    rules.PortSet // empty = any port
	PortSpec string        // original text, for messages
	BlockLAN bool
}

// Active reports whether the guard restricts anything.
func (g Guard) Active() bool { return !g.Ports.Any() || g.BlockLAN }

// Reason prefixes used for guard decisions (shown in logs and the audit).
const (
	ReasonGuardPort = "port not allowed by profile"
	ReasonGuardLAN  = "local network blocked by profile"
)

// check returns a non-empty reason if the request must be refused.
func (g Guard) check(host string, port int) string {
	if !g.Ports.Contains(port) {
		return fmt.Sprintf("%s (port %d; allowed: %s)", ReasonGuardPort, port, g.PortSpec)
	}
	if g.BlockLAN && localHost(host) {
		return fmt.Sprintf("%s (%s)", ReasonGuardLAN, host)
	}
	return ""
}

// localHost reports whether host is a local-network IP literal or a name that
// only exists in local networks.
func localHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if ip := net.ParseIP(h); ip != nil {
		return LocalIP(ip)
	}
	if h == "localhost" {
		return true
	}
	for _, suf := range []string{".localhost", ".local", ".lan", ".home.arpa", ".internal"} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return !strings.Contains(h, ".") // single-label names resolve on the LAN
}

// LocalIP reports whether ip belongs to a local network: loopback, private
// (RFC 1918 / RFC 4193), link-local, unspecified or multicast.
func LocalIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified()
}

// lanControl is a net.Dialer Control hook that refuses a socket whose
// resolved destination is local. It catches public names that resolve to
// local addresses (DNS rebinding) for every direct dial, whichever resolver
// was used.
func lanControl(network, address string, _ syscall.RawConn) error {
	h, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(h); ip != nil && LocalIP(ip) {
		if ip.IsUnspecified() {
			return ErrSinkhole
		}
		return fmt.Errorf("%w (%s)", ErrLAN, h)
	}
	return nil
}
