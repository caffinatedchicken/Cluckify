package proxy

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/ban"
	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/version"
)

func writeHTTPError(c net.Conn, code int, msg string) {
	body := msg + "\n"
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\nX-Cluckify: %s\r\n\r\n%s",
		code, http.StatusText(code), len(body), version.Version, body)
	lingeringClose(c)
}

// lingeringClose sends FIN and briefly drains the client before the socket
// is closed. On Windows, closing a socket that still has (or soon receives)
// unread data sends a TCP RST, and the peer may then lose the response we
// just wrote ("An existing connection was forcibly closed"). Go's own HTTP
// server does the same (closeWriteAndWait).
func lingeringClose(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
		c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		io.Copy(io.Discard, io.LimitReader(c, 64<<10))
	}
}

func (s *Server) handleHTTP(c net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		host, portStr, err := net.SplitHostPort(req.Host)
		port, perr := strconv.Atoi(portStr)
		if err != nil || perr != nil || port < 1 || port > 65535 {
			s.invalidRequest(c, "invalid CONNECT target")
			writeHTTPError(c, http.StatusBadRequest, "CLUCKPROXY: invalid CONNECT target")
			return
		}
		mc := s.begin(c, "HTTPS", host, port)
		if blocked, why := s.authorize(mc); blocked {
			writeHTTPError(c, http.StatusForbidden, "CLUCKPROXY: blocked ("+why+")")
			s.Mon.Finish(mc, monitor.StatusBlocked, why)
			return
		}
		ctx, cancel := dialCtx()
		up, route, err := s.Dial(ctx, host, port)
		cancel()
		if err != nil {
			writeHTTPError(c, http.StatusBadGateway, "CLUCKPROXY: "+err.Error())
			st := monitor.StatusFailed
			if blockedDialErr(err) {
				st = monitor.StatusBlocked
				if errors.Is(err, ErrLAN) {
					s.violation(mc, ban.KindLAN, err.Error())
				}
			}
			s.Mon.Finish(mc, st, err.Error())
			return
		}
		s.Mon.Update(mc, func(x *monitor.Conn) { x.Route = route })
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			up.Close()
			s.Mon.Finish(mc, monitor.StatusFailed, err.Error())
			return
		}
		s.relay(mc, c, br, up)
		return
	}

	// Plain HTTP proxy request: requires an absolute URL.
	if req.URL == nil || req.URL.Host == "" {
		s.invalidRequest(c, "not a proxy request (direct request to the proxy port)")
		writeHTTPError(c, http.StatusBadRequest, "This is CLUCKPROXY, a local HTTP/HTTPS/SOCKS5 proxy. Configure it as a proxy in your application.")
		return
	}
	if req.URL.Scheme != "" && req.URL.Scheme != "http" {
		writeHTTPError(c, http.StatusBadRequest, "CLUCKPROXY: only http:// requests or CONNECT are supported")
		return
	}
	host := req.URL.Hostname()
	port := 80
	if p := req.URL.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
			port = n
		}
	}
	mc := s.begin(c, "HTTP", host, port)
	if blocked, why := s.authorize(mc); blocked {
		writeHTTPError(c, http.StatusForbidden, "CLUCKPROXY: blocked ("+why+")")
		s.Mon.Finish(mc, monitor.StatusBlocked, why)
		return
	}
	ctx, cancel := dialCtx()
	up, route, err := s.Dial(ctx, host, port)
	cancel()
	if err != nil {
		writeHTTPError(c, http.StatusBadGateway, "CLUCKPROXY: "+err.Error())
		st := monitor.StatusFailed
		if blockedDialErr(err) {
			st = monitor.StatusBlocked
			if errors.Is(err, ErrLAN) {
				s.violation(mc, ban.KindLAN, err.Error())
			}
		}
		s.Mon.Finish(mc, st, err.Error())
		return
	}
	s.Mon.Update(mc, func(x *monitor.Conn) { x.Route = route })

	// Remove proxy-only headers; one request per client connection keeps
	// routing and accounting unambiguous.
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Authenticate")
	if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		req.Header.Del("Keep-Alive")
		req.Close = true
	}
	cw := &countWriter{w: up, n: &mc.Up}
	if err := req.Write(cw); err != nil {
		up.Close()
		s.Mon.Finish(mc, monitor.StatusFailed, err.Error())
		return
	}
	s.relay(mc, c, br, up)
}

// httpConnect performs an HTTP CONNECT handshake with an upstream proxy.
func httpConnect(c net.Conn, target string, u config.Upstream) error {
	c.SetDeadline(timeNowPlus(handshakeTimeout))
	defer c.SetDeadline(zeroTime)
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if u.Username != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(u.Username + ":" + u.Password))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(c, b.String()); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	// Read the response byte-by-byte up to the blank line so that no tunnel
	// bytes are consumed into a buffer we would then lose.
	var hdr []byte
	one := make([]byte, 1)
	for !strings.HasSuffix(string(hdr), "\r\n\r\n") {
		if _, err := c.Read(one); err != nil {
			return fmt.Errorf("upstream: %w", err)
		}
		hdr = append(hdr, one[0])
		if len(hdr) > 16<<10 {
			return fmt.Errorf("upstream: response header too large")
		}
	}
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(string(hdr))), nil)
	if err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upstream refused CONNECT: %s", resp.Status)
	}
	return nil
}
