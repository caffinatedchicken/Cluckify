package proxy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/ban"
	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
)

var zeroTime time.Time

func timeNowPlus(d time.Duration) time.Time { return time.Now().Add(d) }

// SOCKS5 reply codes (RFC 1928).
const (
	repSucceeded          = 0x00
	repGeneralFailure     = 0x01
	repNotAllowed         = 0x02
	repNetworkUnreachable = 0x03
	repHostUnreachable    = 0x04
	repConnRefused        = 0x05
	repCmdNotSupported    = 0x07
	repAddrNotSupported   = 0x08
)

func socksReply(w io.Writer, rep byte) {
	// BND.ADDR 0.0.0.0:0 — we don't disclose the outbound address.
	w.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	if rep != repSucceeded {
		if c, ok := w.(net.Conn); ok {
			lingeringClose(c) // make sure the client reads the refusal (Windows RST)
		}
	}
}

func (s *Server) handleSOCKS5(c net.Conn, br *bufio.Reader) {
	// Greeting: VER NMETHODS METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	noAuth := false
	for _, m := range methods {
		if m == 0x00 {
			noAuth = true
		}
	}
	if !noAuth {
		c.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER CMD RSV ATYP DST.ADDR DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 {
		if err == nil {
			s.invalidRequest(c, "malformed SOCKS5 request")
		}
		return
	}
	host, err := readSocksAddr(br, req[3])
	if err != nil {
		s.invalidRequest(c, "invalid SOCKS5 address")
		socksReply(c, repAddrNotSupported)
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb))
	if req[1] != 0x01 { // only CONNECT; UDP ASSOCIATE/BIND not supported
		socksReply(c, repCmdNotSupported)
		return
	}
	if port == 0 {
		socksReply(c, repAddrNotSupported)
		return
	}

	mc := s.begin(c, "SOCKS5", host, port)
	if blocked, why := s.authorize(mc); blocked {
		socksReply(c, repNotAllowed)
		s.Mon.Finish(mc, monitor.StatusBlocked, why)
		return
	}
	ctx, cancel := dialCtx()
	up, route, err := s.Dial(ctx, host, port)
	cancel()
	if err != nil {
		rep := byte(repHostUnreachable)
		st := monitor.StatusFailed
		var ne net.Error
		switch {
		case blockedDialErr(err):
			rep, st = repNotAllowed, monitor.StatusBlocked
			if errors.Is(err, ErrLAN) {
				s.violation(mc, ban.KindLAN, err.Error())
			}
		case errors.Is(err, ErrBind):
			rep = repNetworkUnreachable
		case errors.Is(err, ErrDNS):
			rep = repHostUnreachable
		case errors.As(err, &ne) && ne.Timeout():
			rep = repHostUnreachable
		default:
			if isRefused(err) {
				rep = repConnRefused
			}
		}
		socksReply(c, rep)
		s.Mon.Finish(mc, st, err.Error())
		return
	}
	s.Mon.Update(mc, func(x *monitor.Conn) { x.Route = route })
	socksReply(c, repSucceeded)
	s.relay(mc, c, br, up)
}

func isRefused(err error) bool {
	var oe *net.OpError
	if errors.As(err, &oe) {
		return oe.Op == "dial" && !oe.Timeout()
	}
	return false
}

func readSocksAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", err
		}
		if l[0] == 0 {
			return "", errors.New("empty domain")
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	}
	return "", fmt.Errorf("unsupported address type %d", atyp)
}

// socks5Connect performs a SOCKS5 client handshake with an upstream proxy.
// Domain names are passed through unresolved so DNS happens at the upstream
// (prevents local DNS leaks when chaining through a VPN/Tor-style SOCKS proxy).
func socks5Connect(c net.Conn, host string, port int, u config.Upstream) error {
	c.SetDeadline(timeNowPlus(handshakeTimeout))
	defer c.SetDeadline(zeroTime)
	methods := []byte{0x00}
	if u.Username != "" {
		methods = []byte{0x02, 0x00}
	}
	if _, err := c.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	if resp[0] != 0x05 {
		return errors.New("upstream is not a SOCKS5 proxy")
	}
	switch resp[1] {
	case 0x00:
	case 0x02:
		if u.Username == "" {
			return errors.New("upstream requires authentication")
		}
		if len(u.Username) > 255 || len(u.Password) > 255 {
			return errors.New("upstream credentials too long")
		}
		msg := []byte{0x01, byte(len(u.Username))}
		msg = append(msg, u.Username...)
		msg = append(msg, byte(len(u.Password)))
		msg = append(msg, u.Password...)
		if _, err := c.Write(msg); err != nil {
			return fmt.Errorf("upstream: %w", err)
		}
		if _, err := io.ReadFull(c, resp); err != nil {
			return fmt.Errorf("upstream: %w", err)
		}
		if resp[1] != 0x00 {
			return errors.New("upstream authentication failed")
		}
	default:
		return errors.New("upstream offered no acceptable auth method")
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	h := make([]byte, 4)
	if _, err := io.ReadFull(c, h); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	if h[1] != repSucceeded {
		return fmt.Errorf("upstream SOCKS5 error code %d", h[1])
	}
	if _, err := readSocksAddr(c, h[3]); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	return nil
}
