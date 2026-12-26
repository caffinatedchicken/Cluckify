package proxy

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/caffinatedchicken/Cluckify/internal/rules"
)

func guardFor(t *testing.T, ports string, lan bool) Guard {
	t.Helper()
	p, err := rules.ParsePortSet(ports)
	if err != nil {
		t.Fatal(err)
	}
	return Guard{Ports: p, PortSpec: ports, BlockLAN: lan}
}

// lastReason returns all recorded block/failure reasons (newline-joined),
// independent of the monitor's list order.
func lastReason(s *Server) string {
	var b []string
	for _, c := range s.Mon.List() {
		b = append(b, c.Reason)
	}
	return strings.Join(b, "\n")
}

func TestGuardPortAllowlistBeatsAllowRules(t *testing.T) {
	// An explicit allow-everything rule must not open ports outside the guard.
	s, addr := startProxy(t, rules.Allow, []rules.Rule{{ID: "a", Enabled: true, Action: rules.Allow, Host: "*"}})
	_, _, port := origin(t)
	s.SetSettings(Settings{Guard: guardFor(t, "80,443", false)})
	_, rep, err := socksGet(addr, "127.0.0.1", port, "/")
	if err != nil || rep == 0 {
		t.Fatalf("port %d must be refused: rep=%d err=%v", port, rep, err)
	}
	waitFor(t, func() bool { return strings.Contains(lastReason(s), ReasonGuardPort) })

	s.SetSettings(Settings{Guard: guardFor(t, "80,443,"+strconv.Itoa(port), false)})
	body, rep, err := socksGet(addr, "127.0.0.1", port, "/ok")
	if err != nil || rep != 0 || body != "hello /ok" {
		t.Fatalf("allowed port refused: body=%q rep=%d err=%v", body, rep, err)
	}
}

func TestGuardBlocksLocalAddressesAndNames(t *testing.T) {
	s, addr := startProxy(t, rules.Allow, nil)
	_, _, port := origin(t)
	s.SetSettings(Settings{Guard: guardFor(t, "", true)})
	for _, h := range []string{"127.0.0.1", "localhost", "printer.local", "nas", "router.home.arpa"} {
		if _, rep, err := socksGet(addr, h, port, "/"); err != nil || rep == 0 {
			t.Errorf("%s must be refused: rep=%d err=%v", h, rep, err)
		}
	}
	// HTTP proxy path too.
	resp, err := httpClientVia(addr).Get("http://127.0.0.1:" + strconv.Itoa(port) + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("HTTP status %d, want 403", resp.StatusCode)
	}
}

func TestGuardRefusesNamesResolvingToLAN(t *testing.T) {
	s, addr := startProxy(t, rules.Allow, nil)
	_, _, port := origin(t)
	res := &stubResolver{m: map[string]net.IP{"public.example": net.IPv4(127, 0, 0, 1)}}
	s.SetSettings(Settings{Resolver: res, Guard: guardFor(t, "", true)})
	if _, rep, err := socksGet(addr, "public.example", port, "/"); err != nil || rep == 0 {
		t.Fatalf("rebinding must be refused: rep=%d err=%v", rep, err)
	}
	waitFor(t, func() bool { return strings.Contains(lastReason(s), ReasonGuardLAN) })
	// Without the guard the same name works (the guard caused the refusal).
	s.SetSettings(Settings{Resolver: res})
	if body, rep, err := socksGet(addr, "public.example", port, "/x"); err != nil || rep != 0 || body != "hello /x" {
		t.Fatalf("body=%q rep=%d err=%v", body, rep, err)
	}
}

func TestLanControlAndLocalIP(t *testing.T) {
	for _, a := range []string{"127.0.0.1:80", "10.1.2.3:443", "192.168.0.1:443", "172.16.5.5:1", "169.254.1.1:80", "[::1]:80", "[fe80::1]:80", "[fd00::1]:443", "224.0.0.1:80"} {
		if err := lanControl("tcp", a, nil); !errors.Is(err, ErrLAN) {
			t.Errorf("%s: %v", a, err)
		}
	}
	// A DNS filter's "blocked" answer is refused too, and named as such.
	for _, a := range []string{"0.0.0.0:80", "[::]:443"} {
		if err := lanControl("tcp", a, nil); !errors.Is(err, ErrSinkhole) {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, a := range []string{"1.1.1.1:443", "[2606:4700::1111]:443", "8.8.8.8:80"} {
		if err := lanControl("tcp", a, nil); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	if localHost("example.com") || !localHost("[::1]") || !localHost("LOCALHOST.") {
		t.Fatal("localHost")
	}
}
