package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	yes := [][2]string{
		{"0.3.0-rc.5", "0.3.0"}, {"0.3.0", "0.3.1"}, {"0.3.0", "0.3.1-rc.1"}, {"0.3.0-rc.5", "0.3.0-rc.10"},
		{"0.3.0-alpha.24", "0.3.0-rc.1"}, {"0.3.9", "0.4.0"}, {"0.9.9", "1.0.0"}, {"0.3.0-rc", "0.3.0-rc.1"},
	}
	for _, c := range yes {
		if !Newer(c[0], c[1]) {
			t.Errorf("%s -> %s should be newer", c[0], c[1])
		}
	}
	no := [][2]string{
		{"0.3.0", "0.3.0"}, {"0.3.0", "0.3.0-rc.5"}, {"0.3.1", "0.3.0"}, {"0.3.0", "garbage"}, {"0.3.0", "0.3"},
		{"dev", "0.3.0"}, {"0.3.0", "0.3.0-"},
	}
	for _, c := range no {
		if Newer(c[0], c[1]) {
			t.Errorf("%s -> %s should not be newer", c[0], c[1])
		}
	}
}

const sample = `[
 {"tag_name":"v0.3.1-rc.1","html_url":"https://github.com/caffinatedchicken/Cluckify/releases/tag/v0.3.1-rc.1","prerelease":true},
 {"tag_name":"v0.3.0","html_url":"https://github.com/caffinatedchicken/Cluckify/releases/tag/v0.3.0"},
 {"tag_name":"v9.9.9","html_url":"https://evil.example/releases/tag/v9.9.9"},
 {"tag_name":"v8.0.0","html_url":"https://github.com/caffinatedchicken/Cluckify/releases/tag/v8.0.0","draft":true},
 {"tag_name":"weird","html_url":"https://github.com/caffinatedchicken/Cluckify/releases/tag/weird"}
]`

func TestPick(t *testing.T) {
	r, err := pick(strings.NewReader(sample), false)
	if err != nil || r.Version != "0.3.0" {
		t.Fatalf("stable: %+v %v", r, err)
	}
	r, err = pick(strings.NewReader(sample), true)
	if err != nil || r.Version != "0.3.1-rc.1" || !r.Prerelease {
		t.Fatalf("with pre: %+v %v", r, err)
	}
	if _, err := pick(strings.NewReader(`[]`), true); err == nil {
		t.Fatal("empty list must fail")
	}
	if _, err := pick(strings.NewReader(`<html>`), true); err == nil {
		t.Fatal("garbage must fail")
	}
}

func TestLatestSendsNothingButUA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "CLUCKIFY" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected headers: %v", r.Header)
		}
		w.Write([]byte(sample))
	}))
	defer srv.Close()
	c := srv.Client()
	// Point the request at the test server.
	c.Transport = rewrite{base: c.Transport, to: srv.URL}
	r, err := Latest(context.Background(), c, false)
	if err != nil || r.Version != "0.3.0" {
		t.Fatalf("%+v %v", r, err)
	}
}

type rewrite struct {
	base http.RoundTripper
	to   string
}

func (rw rewrite) RoundTrip(r *http.Request) (*http.Response, error) {
	u := *r.URL
	nu, _ := http.NewRequest(r.Method, rw.to+u.Path+"?"+u.RawQuery, nil)
	nu.Header = r.Header
	return rw.base.RoundTrip(nu)
}
