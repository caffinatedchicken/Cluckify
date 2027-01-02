package mirror

import "testing"

func TestCheck(t *testing.T) {
	c := New(DefaultProtected, []string{"burger.dk"})
	cases := []struct {
		host, of, kind string
	}{
		// the real thing, subdomains and sisters: never reported
		{"mitid.dk", "", ""},
		{"nemlog-in.mitid.dk", "", ""},
		{"github.io", "", ""},
		{"raw.githubusercontent.com", "", ""},
		{"account.proton.me:443", "", ""},
		{"example.com", "", ""},
		{"192.168.1.1", "", ""},
		{"localhost", "", ""},
		// confusable characters
		{"rnitid.dk", "mitid.dk", "confusable"},           // rn → m
		{"githuв.com", "github.com", "typo"},              // в is not a confusable, but one letter away
		{"gіthub.com", "github.com", "confusable"},        // Cyrillic і
		{"xn--gthub-n2e.com", "github.com", "confusable"}, // punycode of gіthub.com
		{"xn--mitd-n9d.dk", "mitid.dk", "confusable"},     // punycode of mitіd.dk
		{"login.rnitid.dk", "mitid.dk", "confusable"},     // look-alike with a subdomain
		{"pr0ton.me", "proton.me", "confusable"},          // 0 → o
		{"bitvvarden.com", "bitwarden.com", "confusable"}, // vv → w
		// the name used elsewhere
		{"mitid-dk.com", "mitid.dk", "name"},
		{"mitid.dk.refund-now.net", "mitid.dk", "name"},
		{"mitid.com", "mitid.dk", "name"},
		{"skat-refusion.net", "skat.dk", "name"},
		{"e-boks.help", "e-boks.dk", "name"},
		// one letter away from a long name
		{"borgr.dk", "borger.dk", "typo"},
		{"bitwarten.com", "bitwarden.com", "typo"},
		{"sundhedd.dk", "sundhed.dk", "typo"},
		// short names are not typo-checked (skat → skab.dk is fine)
		{"skab.dk", "", ""},
		// approved by the user
		{"burger.dk", "", ""},
		{"www.burger.dk", "", ""},
	}
	for _, tc := range cases {
		m, ok := c.Check(tc.host)
		if tc.of == "" {
			if ok {
				t.Errorf("%q: unexpected match %+v", tc.host, m)
			}
			continue
		}
		if !ok || m.Of != tc.of || m.Kind != tc.kind {
			t.Errorf("%q: got %+v ok=%v, want of=%s kind=%s", tc.host, m, ok, tc.of, tc.kind)
		}
	}
}

func TestWhyNamesTheTrick(t *testing.T) {
	c := New([]string{"microsoft.com"}, nil)
	m, ok := c.Check("rnicrosoft.com")
	if !ok || m.Why != `rnicrosoft.com looks like microsoft.com but is not ("rn" looks like "m")` {
		t.Fatalf("%+v", m)
	}
	m, ok = c.Check("microsоft.com") // Cyrillic о
	if !ok || m.Why != `microsоft.com looks like microsoft.com but is not (Cyrillic "о" looks like "o")` {
		t.Fatalf("%+v", m)
	}
}

func TestPunycode(t *testing.T) {
	for in, want := range map[string]string{
		"mller-kva": "müller", // RFC 3492 style example
		"bcher-kva": "bücher",
		"gthub-n2e": "gіthub", // Cyrillic і; vectors from Python's punycode codec
		"90aw3a":    "бцм",
	} {
		if got, ok := punyDecode(in); !ok || got != want {
			t.Errorf("punyDecode(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
	if _, ok := punyDecode("!!"); ok {
		t.Error("invalid input accepted")
	}
}

func TestEmptyAndNil(t *testing.T) {
	var c *Checker
	if _, ok := c.Check("rnitid.dk"); ok {
		t.Error("nil checker matched")
	}
	if _, ok := New(nil, nil).Check("rnitid.dk"); ok {
		t.Error("empty checker matched")
	}
	var h *Holder
	if h.Get() != nil {
		t.Error("nil holder")
	}
}

func TestDistance1(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"borger", "borgr", true}, {"borger", "borger", false}, {"borger", "burger", true}, {"borger", "bxrgxr", false}, {"ab", "abcd", false}} {
		if got := distance1(c.a, c.b); got != c.want {
			t.Errorf("distance1(%q,%q)=%v", c.a, c.b, got)
		}
	}
}
