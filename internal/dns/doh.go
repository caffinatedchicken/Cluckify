package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DialFunc opens a TCP connection (lets the resolver follow the profile's
// route, e.g. a bound VPN adapter).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Resolver resolves host names to IP addresses.
type Resolver interface {
	Resolve(ctx context.Context, host string) ([]net.IP, error)
	// Name describes the resolver for display, e.g. "DoH Quad9 Secure".
	Name() string
}

// ErrResolver wraps failures of the encrypted resolver. The proxy treats it
// as fail-closed: no plaintext fallback happens unless explicitly configured.
var ErrResolver = errors.New("encrypted DNS failed")

// DoH is a DNS-over-HTTPS client with a positive/negative cache.
type DoH struct {
	name     string
	endpoint *url.URL
	client   *http.Client
	cache    *cache
	timeout  time.Duration
}

// DoHOptions configures a DoH resolver.
type DoHOptions struct {
	Name      string
	URL       string   // https://host/dns-query
	Bootstrap []string // IPs of the DoH server, so its own name needs no lookup
	Dial      DialFunc // optional custom dialer (route); default net.Dialer
	TLSConfig *tls.Config
	Timeout   time.Duration
}

// NewDoH builds a DoH resolver.
func NewDoH(o DoHOptions) (*DoH, error) {
	u, err := url.Parse(o.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("DoH URL must be https://host/path without credentials: %q", o.URL)
	}
	var boot []string
	for _, b := range o.Bootstrap {
		ip := net.ParseIP(strings.TrimSpace(b))
		if ip == nil {
			return nil, fmt.Errorf("invalid bootstrap IP %q", b)
		}
		boot = append(boot, ip.String())
	}
	dial := o.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		dial = d.DialContext
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        4,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		Proxy:               nil, // never use a system proxy for DNS
		TLSClientConfig:     o.TLSConfig,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Pin the DoH server to its bootstrap IPs (no plaintext lookup).
			h, _, _ := net.SplitHostPort(addr)
			if strings.EqualFold(h, host) && len(boot) > 0 {
				var last error
				for _, i := range rand.Perm(len(boot)) {
					c, err := dial(ctx, network, net.JoinHostPort(boot[i], port))
					if err == nil {
						return c, nil
					}
					last = err
				}
				return nil, last
			}
			return dial(ctx, network, addr)
		},
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	to := o.Timeout
	if to == 0 {
		to = 8 * time.Second
	}
	name := o.Name
	if name == "" {
		name = "DoH " + host
	}
	return &DoH{name: name, endpoint: u, client: &http.Client{Transport: tr, Timeout: to}, cache: newCache(4096), timeout: to}, nil
}

// Name implements Resolver.
func (d *DoH) Name() string { return d.name }

// Resolve implements Resolver: A and AAAA in parallel, cached by TTL.
func (d *DoH) Resolve(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return []net.IP{ip}, nil
	}
	name, err := normalizeName(host)
	if err != nil {
		return nil, err
	}
	if ips, err, ok := d.cache.get(name); ok {
		return ips, err
	}
	type res struct {
		a   Answer
		err error
	}
	ch := make(chan res, 2)
	for _, t := range []uint16{TypeA, TypeAAAA} {
		go func(t uint16) {
			a, err := d.query(ctx, name, t)
			ch <- res{a, err}
		}(t)
	}
	var ips []net.IP
	var firstErr error
	nx := 0
	ttl := uint32(0)
	for i := 0; i < 2; i++ {
		r := <-ch
		switch {
		case r.err != nil:
			if firstErr == nil {
				firstErr = r.err
			}
		case r.a.Rcode == RcodeNXDomain:
			nx++
		case r.a.Rcode != RcodeSuccess:
			if firstErr == nil {
				firstErr = fmt.Errorf("server returned rcode %d", r.a.Rcode)
			}
		default:
			ips = append(ips, r.a.IPs...)
			if r.a.TTL > 0 && (ttl == 0 || r.a.TTL < ttl) {
				ttl = r.a.TTL
			}
		}
	}
	if len(ips) > 0 {
		// IPv4 first: most compatible, and bound adapters often lack IPv6.
		sortV4First(ips)
		d.cache.put(name, ips, nil, ttl)
		return ips, nil
	}
	if nx == 2 || (nx == 1 && firstErr == nil) {
		d.cache.put(name, nil, ErrNXDomain, 30)
		return nil, ErrNXDomain
	}
	if firstErr == nil {
		return nil, fmt.Errorf("%w: no addresses for %s", ErrResolver, name)
	}
	return nil, fmt.Errorf("%w: %v", ErrResolver, firstErr)
}

func sortV4First(ips []net.IP) {
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip.To4() != nil {
			out = append(out, ip)
		}
	}
	for _, ip := range ips {
		if ip.To4() == nil {
			out = append(out, ip)
		}
	}
	copy(ips, out)
}

func (d *DoH) query(ctx context.Context, name string, t uint16) (Answer, error) {
	q, err := BuildQuery(name, t)
	if err != nil {
		return Answer{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.endpoint.String(), bytes.NewReader(q))
	if err != nil {
		return Answer{}, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := d.client.Do(req)
	if err != nil {
		return Answer{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Answer{}, fmt.Errorf("DoH server returned HTTP %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/dns-message") {
		return Answer{}, fmt.Errorf("DoH server returned unexpected content type %q", ct)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return Answer{}, err
	}
	return ParseResponse(body, name, t)
}

// System resolves through the operating system (plaintext DNS). Used only
// when a profile explicitly chooses it or allows fallback.
type System struct{}

// Name implements Resolver.
func (System) Name() string { return "Windows DNS" }

// Resolve implements Resolver.
func (System) Resolve(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	sortV4First(out)
	return out, nil
}

// WithFallback tries primary and, only if it fails for a reason other than
// NXDOMAIN, the fallback. This weakens privacy and must be opt-in.
type WithFallback struct {
	Primary, Fallback Resolver
}

// Name implements Resolver.
func (w WithFallback) Name() string {
	return w.Primary.Name() + " (fallback: " + w.Fallback.Name() + ")"
}

// Resolve implements Resolver.
func (w WithFallback) Resolve(ctx context.Context, host string) ([]net.IP, error) {
	ips, err := w.Primary.Resolve(ctx, host)
	if err == nil || errors.Is(err, ErrNXDomain) {
		return ips, err
	}
	return w.Fallback.Resolve(ctx, host)
}

// ---------------------------------------------------------------- cache

type entry struct {
	ips []net.IP
	err error
	exp time.Time
}

type cache struct {
	mu  sync.Mutex
	m   map[string]entry
	max int
	now func() time.Time
}

func newCache(max int) *cache { return &cache{m: map[string]entry{}, max: max, now: time.Now} }

func (c *cache) get(name string) ([]net.IP, error, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[name]
	if !ok || c.now().After(e.exp) {
		return nil, nil, false
	}
	return e.ips, e.err, true
}

func (c *cache) put(name string, ips []net.IP, err error, ttl uint32) {
	if ttl < 30 {
		ttl = 30
	}
	if ttl > 3600 {
		ttl = 3600
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		now := c.now()
		for k, v := range c.m {
			if now.After(v.exp) || len(c.m) >= c.max {
				delete(c.m, k)
			}
			if len(c.m) < c.max*3/4 {
				break
			}
		}
	}
	c.m[name] = entry{ips: ips, err: err, exp: c.now().Add(time.Duration(ttl) * time.Second)}
}

// Len returns the number of cached names (for diagnostics).
func (d *DoH) Len() int {
	d.cache.mu.Lock()
	defer d.cache.mu.Unlock()
	return len(d.cache.m)
}
