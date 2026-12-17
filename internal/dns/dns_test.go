package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// buildResponse creates a response for q with the given answers.
// Each answer is (name, type, ttl, rdata); names are written uncompressed
// except CNAME targets, which use a compression pointer to test that path.
type rrSpec struct {
	name  string
	typ   uint16
	ttl   uint32
	rdata []byte
}

func encName(n string) []byte {
	var b []byte
	for _, l := range strings.Split(n, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func buildResponse(q []byte, rcode int, rrs []rrSpec) []byte {
	// Copy header + question (strip OPT from additional).
	qEnd := 12
	for q[qEnd] != 0 {
		qEnd += int(q[qEnd]) + 1
	}
	qEnd += 5
	b := append([]byte(nil), q[:qEnd]...)
	binary.BigEndian.PutUint16(b[2:], 0x8180|uint16(rcode))
	binary.BigEndian.PutUint16(b[6:], uint16(len(rrs)))
	binary.BigEndian.PutUint16(b[10:], 0)
	for _, r := range rrs {
		if r.name == "@q" {
			b = append(b, 0xC0, 12) // pointer to the question name
		} else {
			b = append(b, encName(r.name)...)
		}
		b = binary.BigEndian.AppendUint16(b, r.typ)
		b = binary.BigEndian.AppendUint16(b, classIN)
		b = binary.BigEndian.AppendUint32(b, r.ttl)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.rdata)))
		b = append(b, r.rdata...)
	}
	return b
}

func qInfo(q []byte) (string, uint16) {
	n, off, _ := readName(q, 12)
	return n, binary.BigEndian.Uint16(q[off:])
}

// fakeDoH serves a tiny zone over TLS.
func fakeDoH(t *testing.T, hits *atomic.Int32) *httptest.Server {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad", 400)
			return
		}
		q, _ := io.ReadAll(r.Body)
		name, typ := qInfo(q)
		var resp []byte
		switch {
		case name == "www.example.test" && typ == TypeA:
			// CNAME → example.test, then A
			resp = buildResponse(q, 0, []rrSpec{
				{"@q", TypeCNAME, 300, encName("example.test")},
				{"example.test", TypeA, 120, []byte{127, 0, 0, 1}},
			})
		case name == "example.test" && typ == TypeA:
			resp = buildResponse(q, 0, []rrSpec{{"@q", TypeA, 60, []byte{127, 0, 0, 1}}})
		case name == "v6.test" && typ == TypeAAAA:
			resp = buildResponse(q, 0, []rrSpec{{"@q", TypeAAAA, 60, net.ParseIP("::1").To16()}})
		case strings.HasSuffix(name, ".test"):
			resp = buildResponse(q, 0, nil) // NODATA
		default:
			resp = buildResponse(q, RcodeNXDomain, nil)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(resp)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func newTestDoH(t *testing.T, ts *httptest.Server) *DoH {
	tc := ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(ts.URL, "https://"))
	d, err := NewDoH(DoHOptions{
		Name: "test", URL: "https://doh.example:" + port + "/dns-query",
		Bootstrap: []string{"127.0.0.1"}, TLSConfig: tc,
	})
	if err != nil {
		t.Fatal(err)
	}
	// httptest cert is for example.com / 127.0.0.1; skip name check via ServerName.
	d.client.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
	return d
}

func TestQueryPaddingAndParse(t *testing.T) {
	q, err := BuildQuery("Example.COM.", TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if len(q)%128 != 0 {
		t.Fatalf("query not padded to 128: %d", len(q))
	}
	if n, typ := qInfo(q); n != "example.com" || typ != TypeA {
		t.Fatalf("question %s %d", n, typ)
	}
	if _, err := BuildQuery("bad..name", TypeA); err == nil {
		t.Fatal("accepted invalid name")
	}
}

func TestDoHResolveCNAMEAndCache(t *testing.T) {
	var hits atomic.Int32
	d := newTestDoH(t, fakeDoH(t, &hits))
	ips, err := d.Resolve(context.Background(), "www.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("ips %v", ips)
	}
	before := hits.Load()
	if _, err := d.Resolve(context.Background(), "WWW.example.test."); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != before {
		t.Fatal("second lookup was not served from cache")
	}
	ips, err = d.Resolve(context.Background(), "v6.test")
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("::1")) {
		t.Fatalf("v6: %v %v", ips, err)
	}
}

func TestDoHNXDomain(t *testing.T) {
	d := newTestDoH(t, fakeDoH(t, nil))
	if _, err := d.Resolve(context.Background(), "nope.invalid"); !errors.Is(err, ErrNXDomain) {
		t.Fatalf("want NXDOMAIN, got %v", err)
	}
}

func TestDoHFailureIsFailClosed(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "down", 503) }))
	defer ts.Close()
	d := newTestDoH(t, ts)
	_, err := d.Resolve(context.Background(), "localhost") // resolvable by the OS!
	if !errors.Is(err, ErrResolver) {
		t.Fatalf("expected ErrResolver, got %v", err)
	}
	// With explicit fallback it would use the OS.
	w := WithFallback{Primary: d, Fallback: System{}}
	if ips, err := w.Resolve(context.Background(), "localhost"); err != nil || len(ips) == 0 {
		t.Fatalf("fallback: %v %v", ips, err)
	}
}

func TestRejectsUnsafeURLs(t *testing.T) {
	for _, u := range []string{"http://dns.example/dns-query", "https://user:pw@dns.example/q", "dns.example"} {
		if _, err := NewDoH(DoHOptions{URL: u}); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
	if _, err := NewDoH(DoHOptions{URL: "https://dns.example/q", Bootstrap: []string{"not-an-ip"}}); err == nil {
		t.Error("accepted bad bootstrap")
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	for _, b := range [][]byte{nil, {1, 2, 3}, make([]byte, 12)} {
		if _, err := ParseResponse(b, "x.test", TypeA); err == nil {
			t.Errorf("accepted %v", b)
		}
	}
	// Compression loop.
	q, _ := BuildQuery("x.test", TypeA)
	r := buildResponse(q, 0, nil)
	binary.BigEndian.PutUint16(r[6:], 1)
	r = append(r, 0xC0, byte(len(r))) // pointer to itself
	if _, err := ParseResponse(r, "x.test", TypeA); err == nil {
		t.Error("accepted compression loop")
	}
}

func TestPresetsValid(t *testing.T) {
	for _, p := range Presets {
		if _, err := NewDoH(DoHOptions{URL: p.URL, Bootstrap: p.Bootstrap}); err != nil {
			t.Errorf("%s: %v", p.ID, err)
		}
	}
}

func FuzzParseResponse(f *testing.F) {
	q, _ := BuildQuery("a.test", TypeA)
	f.Add(buildResponse(q, 0, []rrSpec{{"@q", TypeA, 1, []byte{1, 2, 3, 4}}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseResponse(b, "a.test", TypeA) // must not panic
	})
}
