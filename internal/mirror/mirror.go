// Package mirror is CLUCKMIRROR: it spots host names that imitate one of the
// user's important domains without being it – "rnicrosoft.com", "mitid-dk.com",
// a Cyrillic "аpple.com" – and explains why. Pure Go, no network, no lists from
// anyone else: the only reference is the user's own list of trusted domains.
//
// It never claims a name is malicious – only that it is not the domain it
// looks like. The user can approve any name (Allowed).
package mirror

import (
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"unicode/utf8"
)

// DefaultProtected is used when the user has not made a list. One line per
// domain; further words on a line are the domain's own sister domains, which
// are never reported as look-alikes of it.
var DefaultProtected = []string{
	"mitid.dk",
	"borger.dk",
	"skat.dk",
	"sundhed.dk",
	"e-boks.dk",
	"proton.me proton.ch protonmail.com protonvpn.com",
	"github.com github.io githubusercontent.com githubassets.com github.dev",
	"filen.io",
	"bitwarden.com bitwarden.eu",
}

// Match explains one look-alike.
type Match struct {
	Host string // the name that was checked (decoded from punycode)
	Of   string // the protected domain it imitates
	Why  string // plain-language explanation (English; the GUI translates the kind)
	Kind string // "confusable", "name", "typo"
}

type entry struct {
	domain    string   // e.g. mitid.dk
	label     string   // e.g. mitid
	skel      string   // skeleton of domain
	labelSkel string   // skeleton of label
	sisters   []string // own sister domains, never reported
}

// Checker holds the compiled lists. The zero value reports nothing.
type Checker struct {
	prot    []entry
	allowed map[string]bool
	// BlockAll blocks every look-alike; otherwise only confusable ones are
	// blocked and the others are reported but allowed.
	BlockAll bool
}

// Blocks reports whether a match should be refused.
func (c *Checker) Blocks(m Match) bool { return m.Kind == "confusable" || (c != nil && c.BlockAll) }

// New compiles the protected and allowed lists. Invalid lines are ignored.
func New(protected, allowed []string) *Checker {
	c := &Checker{allowed: map[string]bool{}}
	for _, line := range protected {
		f := strings.Fields(strings.ToLower(line))
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		d := Normalize(f[0])
		labels := strings.Split(d, ".")
		if len(labels) < 2 || net.ParseIP(d) != nil {
			continue
		}
		e := entry{domain: d, label: labels[len(labels)-2], sisters: nil}
		for _, s := range f[1:] {
			e.sisters = append(e.sisters, Normalize(s))
		}
		e.skel = Skeleton(e.domain)
		e.labelSkel = Skeleton(e.label)
		c.prot = append(c.prot, e)
	}
	for _, a := range allowed {
		if a = Normalize(a); a != "" {
			c.allowed[a] = true
		}
	}
	return c
}

// Protected returns the compiled protected domains (for display).
func (c *Checker) Protected() []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, len(c.prot))
	for _, e := range c.prot {
		out = append(out, e.domain)
	}
	return out
}

// Normalize lower-cases a host, strips a trailing dot and a port, and decodes
// punycode labels (xn--…) so the check sees what a browser would show.
func Normalize(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if host == "" {
		return ""
	}
	labels := strings.Split(host, ".")
	for i, l := range labels {
		if strings.HasPrefix(l, "xn--") {
			if u, ok := punyDecode(l[4:]); ok {
				labels[i] = u
			}
		}
	}
	return strings.Join(labels, ".")
}

// within reports whether host is d or a subdomain of d.
func within(host, d string) bool { return host == d || strings.HasSuffix(host, "."+d) }

// Check reports whether host imitates a protected domain.
func (c *Checker) Check(host string) (Match, bool) {
	if c == nil || len(c.prot) == 0 {
		return Match{}, false
	}
	h := Normalize(host)
	if h == "" || net.ParseIP(h) != nil || !strings.Contains(h, ".") {
		return Match{}, false
	}
	for a := range c.allowed {
		if within(h, a) {
			return Match{}, false
		}
	}
	// A real protected domain, one of its subdomains or sisters is never a look-alike.
	for _, e := range c.prot {
		if within(h, e.domain) {
			return Match{}, false
		}
		for _, s := range e.sisters {
			if within(h, s) {
				return Match{}, false
			}
		}
	}
	hs := Skeleton(h)
	labels := strings.Split(h, ".")
	main := labels[len(labels)-2]
	for _, e := range c.prot {
		// 1. Same skeleton: characters that look alike (Cyrillic а, rn → m, 0 → o …).
		if hs == e.skel || strings.HasSuffix(hs, "."+e.skel) {
			return Match{Host: h, Of: e.domain, Kind: "confusable",
				Why: h + " looks like " + e.domain + " but is not (" + hints(h) + ")"}, true
		}
	}
	for _, e := range c.prot {
		// 2. The protected name used somewhere else: mitid-dk.com, mitid.dk.refund.net, mitid.com.
		if utf8.RuneCountInString(e.label) >= 4 {
			for _, t := range tokens(h) {
				if Skeleton(t) == e.labelSkel {
					return Match{Host: h, Of: e.domain, Kind: "name",
						Why: h + " uses the name \"" + e.label + "\" but is not " + e.domain}, true
				}
			}
		}
	}
	for _, e := range c.prot {
		// 3. One letter away from a long name: borgr.dk, bitwarten.com.
		if utf8.RuneCountInString(e.label) >= 6 && distance1(Skeleton(main), e.labelSkel) {
			return Match{Host: h, Of: e.domain, Kind: "typo",
				Why: h + " is one letter away from " + e.domain}, true
		}
	}
	return Match{}, false
}

// tokens splits a host into its labels and the parts of hyphenated labels.
func tokens(h string) []string {
	var out []string
	for _, l := range strings.Split(h, ".") {
		out = append(out, l)
		if strings.Contains(l, "-") {
			out = append(out, strings.Split(l, "-")...)
		}
	}
	return out
}

// confusable maps characters that look like a Latin letter to that letter.
// A deliberately small, reviewed subset of Unicode's confusables (TR39) for
// the scripts used in homograph attacks: Cyrillic, Greek, digits.
var confusable = map[rune]rune{
	// Cyrillic
	'а': 'a', 'е': 'e', 'ё': 'e', 'һ': 'h', 'і': 'i', 'ї': 'i', 'ј': 'j', 'к': 'k', 'м': 'm',
	'о': 'o', 'р': 'p', 'с': 'c', 'ѕ': 's', 'т': 't', 'у': 'y', 'х': 'x', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'ӏ': 'l',
	'ɡ': 'g',
	// Greek
	'α': 'a', 'β': 'b', 'ε': 'e', 'η': 'n', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u',
	'χ': 'x', 'ω': 'w',
	// digits and lookalike Latin
	'0': 'o', '1': 'l', 'ı': 'i', 'ł': 'l',
}

// sequences that render like a single letter in common fonts.
var sequences = []struct{ from, to, say string }{
	{"rn", "m", `"rn" looks like "m"`},
	{"vv", "w", `"vv" looks like "w"`},
	{"cl", "d", `"cl" looks like "d"`},
}

// Skeleton maps a string to its look-alike form: confusable characters and
// sequences replaced by the Latin letter they imitate. Two strings with the
// same skeleton look the same to a human.
func Skeleton(s string) string {
	var b strings.Builder
	for _, r := range s {
		if m, ok := confusable[r]; ok {
			r = m
		}
		b.WriteRune(r)
	}
	out := b.String()
	for _, q := range sequences {
		out = strings.ReplaceAll(out, q.from, q.to)
	}
	return out
}

// hints lists the look-alike characters found in host, in plain words.
func hints(host string) string {
	seen := map[string]bool{}
	var out []string
	for _, r := range host {
		if m, ok := confusable[r]; ok {
			var s string
			switch {
			case r >= 0x0400 && r <= 0x052F:
				s = `Cyrillic "` + string(r) + `" looks like "` + string(m) + `"`
			case r >= 0x0370 && r <= 0x03FF:
				s = `Greek "` + string(r) + `" looks like "` + string(m) + `"`
			default:
				s = `"` + string(r) + `" looks like "` + string(m) + `"`
			}
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	for _, q := range sequences {
		if strings.Contains(host, q.from) && !seen[q.say] {
			seen[q.say] = true
			out = append(out, q.say)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return "the characters look alike"
	}
	return strings.Join(out, ", ")
}

// distance1 reports whether a and b differ by exactly one insertion,
// deletion or substitution.
func distance1(a, b string) bool {
	ra, rb := []rune(a), []rune(b)
	if len(ra) < len(rb) {
		ra, rb = rb, ra
	}
	switch len(ra) - len(rb) {
	case 0:
		diff := 0
		for i := range ra {
			if ra[i] != rb[i] {
				diff++
			}
		}
		return diff == 1
	case 1:
		i := 0
		for i < len(rb) && ra[i] == rb[i] {
			i++
		}
		return string(ra[i+1:]) == string(rb[i:])
	}
	return false
}

// Holder shares one Checker between all proxy endpoints (like HARD DENY).
type Holder struct{ p atomic.Pointer[Checker] }

// Set replaces the checker (nil = off).
func (h *Holder) Set(c *Checker) { h.p.Store(c) }

// Get returns the current checker (nil = off).
func (h *Holder) Get() *Checker {
	if h == nil {
		return nil
	}
	return h.p.Load()
}

// punyDecode decodes the part of a punycode label after "xn--" (RFC 3492).
func punyDecode(in string) (string, bool) {
	const (
		base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
		initialBias, initialN        = 72, 128
	)
	var out []rune
	if i := strings.LastIndexByte(in, '-'); i >= 0 {
		for _, r := range in[:i] {
			if r >= 0x80 {
				return "", false
			}
			out = append(out, r)
		}
		in = in[i+1:]
	}
	n, bias, i := initialN, initialBias, 0
	adapt := func(delta, numPoints int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / numPoints
		k := 0
		for delta > ((base-tmin)*tmax)/2 {
			delta /= base - tmin
			k += base
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}
	for pos := 0; pos < len(in); {
		oldi, w := i, 1
		for k := base; ; k += base {
			if pos >= len(in) {
				return "", false
			}
			c := in[pos]
			pos++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			if digit > (1<<31-1-i)/w {
				return "", false
			}
			i += digit * w
			t := k - bias
			if t < tmin {
				t = tmin
			} else if t > tmax {
				t = tmax
			}
			if digit < t {
				break
			}
			w *= base - t
		}
		bias = adapt(i-oldi, len(out)+1, oldi == 0)
		n += i / (len(out) + 1)
		i %= len(out) + 1
		if n > utf8.MaxRune {
			return "", false
		}
		out = append(out[:i], append([]rune{rune(n)}, out[i:]...)...)
		i++
	}
	return string(out), true
}
