// Package netinfo lists network adapters and detects likely VPN adapters.
package netinfo

import (
	"net"
	"sort"
	"strings"
)

// Adapter is a simplified network interface description.
type Adapter struct {
	Name      string
	Up        bool
	Loopback  bool
	LikelyVPN bool
	Addrs     []string
	MTU       int
	Index     int
}

var vpnHints = []string{
	"vpn", "tap", "tun", "wireguard", "wg", "openvpn", "nordlynx", "mullvad",
	"proton", "wintun", "tailscale", "zerotier", "ppp", "ipsec", "cisco anyconnect",
	"fortinet", "globalprotect", "expressvpn", "surfshark", "windscribe", "pia",
}

// LooksLikeVPN guesses from the adapter name whether it is a VPN adapter.
// This is a heuristic only and is labelled as such in the UI.
func LooksLikeVPN(name string) bool {
	n := strings.ToLower(name)
	for _, h := range vpnHints {
		if h == "wg" || h == "tun" || h == "tap" || h == "pia" || h == "ppp" {
			// short hints must be whole words to avoid false matches
			for _, w := range strings.FieldsFunc(n, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) {
				if w == h || strings.HasPrefix(w, h) && len(w) <= len(h)+2 {
					return true
				}
			}
			continue
		}
		if strings.Contains(n, h) {
			return true
		}
	}
	return false
}

// List returns all adapters, sorted: up first, then by name.
func List() ([]Adapter, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Adapter, 0, len(ifs))
	for _, i := range ifs {
		a := Adapter{
			Name:      i.Name,
			Up:        i.Flags&net.FlagUp != 0,
			Loopback:  i.Flags&net.FlagLoopback != 0,
			LikelyVPN: LooksLikeVPN(i.Name),
			MTU:       i.MTU,
			Index:     i.Index,
		}
		if addrs, err := i.Addrs(); err == nil {
			for _, ad := range addrs {
				a.Addrs = append(a.Addrs, ad.String())
			}
		}
		out = append(out, a)
	}
	sort.SliceStable(out, func(x, y int) bool {
		if out[x].Up != out[y].Up {
			return out[x].Up
		}
		return strings.ToLower(out[x].Name) < strings.ToLower(out[y].Name)
	})
	return out, nil
}

// Status reports whether the named adapter exists, is up and has an address.
func Status(name string) (exists, usable bool) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return false, false
	}
	if i.Flags&net.FlagUp == 0 {
		return true, false
	}
	addrs, err := i.Addrs()
	if err != nil || len(addrs) == 0 {
		return true, false
	}
	return true, true
}

// AdapterIPs returns the unicast IPv4 and IPv6 addresses of an adapter.
func AdapterIPs(name string) (v4, v6 net.IP, err error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil, nil, err
	}
	addrs, err := i.Addrs()
	if err != nil {
		return nil, nil, err
	}
	for _, a := range addrs {
		var ip net.IP
		switch x := a.(type) {
		case *net.IPNet:
			ip = x.IP
		case *net.IPAddr:
			ip = x.IP
		}
		if ip == nil || ip.IsLinkLocalUnicast() {
			continue
		}
		if ip.To4() != nil {
			if v4 == nil {
				v4 = ip
			}
		} else if v6 == nil {
			v6 = ip
		}
	}
	return v4, v6, nil
}
