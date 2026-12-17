// Package filter is CLUCKFILTER: domain blocklists with validation,
// versioned on-disk storage and rollback.
//
// Lists are only downloaded when the user asks for it; CLUCKIFY ships no
// third-party list. Every entry blocks the listed domain and all of its
// subdomains. Lists can only block: allow exceptions come from the user's
// own rules, which are evaluated first.
package filter

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// Limits protecting against hostile or broken sources.
const (
	MaxBytes   = 64 << 20  // largest list accepted (64 MB)
	MaxEntries = 3_000_000 // largest number of domains accepted
)

// ErrNotAList is returned for content that does not look like a blocklist
// (e.g. an HTML error page).
var ErrNotAList = errors.New("content is not a recognised blocklist")

// Set is an immutable set of blocked domains.
type Set struct {
	m map[string]struct{}
}

// Len returns the number of domains.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.m)
}

// Match reports whether host or one of its parent domains is listed.
// IP literals never match (lists are domain lists).
func (s *Set) Match(host string) bool {
	if s == nil || len(s.m) == 0 {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if h == "" || net.ParseIP(h) != nil {
		return false
	}
	for {
		if _, ok := s.m[h]; ok {
			return true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			return false
		}
		h = h[i+1:]
	}
}

// ParseStats describes a parsed list.
type ParseStats struct {
	Lines, Entries, Duplicates, Invalid, Skipped int
}

// Parse reads hosts files ("0.0.0.0 example.com"), plain domain lists
// ("example.com", "*.example.com") and adblock-style domain rules
// ("||example.com^"). Comments (#, !) and non-domain adblock rules are
// skipped; "@@" exceptions are skipped because lists may only block.
func Parse(r io.Reader) (*Set, ParseStats, error) {
	var st ParseStats
	set := &Set{m: map[string]struct{}{}}
	sc := bufio.NewScanner(io.LimitReader(r, MaxBytes+1))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	read := 0
	candidates := 0
	for sc.Scan() {
		line := sc.Text()
		read += len(line) + 1
		st.Lines++
		if st.Lines <= 20 {
			l := strings.ToLower(line)
			if strings.Contains(l, "<html") || strings.Contains(l, "<!doctype") || strings.Contains(l, "<body") {
				return nil, st, ErrNotAList
			}
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '!' || strings.HasPrefix(line, "[Adblock") {
			continue
		}
		candidates++
		d, ok, skip := parseLine(line)
		switch {
		case skip:
			st.Skipped++
			continue
		case !ok:
			st.Invalid++
			continue
		}
		if _, dup := set.m[d]; dup {
			st.Duplicates++
			continue
		}
		if len(set.m) >= MaxEntries {
			return nil, st, fmt.Errorf("list has more than %d entries", MaxEntries)
		}
		set.m[d] = struct{}{}
	}
	if err := sc.Err(); err != nil {
		return nil, st, err
	}
	if read > MaxBytes {
		return nil, st, fmt.Errorf("list is larger than %d MB", MaxBytes>>20)
	}
	st.Entries = len(set.m)
	// Require real content: at least one domain and mostly valid lines.
	if st.Entries == 0 || (candidates > 0 && st.Invalid*5 > candidates) {
		return nil, st, ErrNotAList
	}
	return set, st, nil
}

var localNames = map[string]bool{
	"localhost": true, "localhost.localdomain": true, "local": true, "broadcasthost": true,
	"ip6-localhost": true, "ip6-loopback": true, "ip6-localnet": true, "ip6-mcastprefix": true,
	"ip6-allnodes": true, "ip6-allrouters": true, "ip6-allhosts": true, "0.0.0.0": true,
}

// parseLine returns (domain, valid, skip).
func parseLine(line string) (string, bool, bool) {
	// Cosmetic/element-hiding rules (example.com##.ad, #@#, #?#, #$#) are not
	// domain rules; check before stripping "#" comments, or they would turn
	// into a block of the whole site.
	if strings.Contains(line, "##") || strings.Contains(line, "#@#") || strings.Contains(line, "#?#") || strings.Contains(line, "#$#") {
		return "", false, true
	}
	// Strip trailing comments ("0.0.0.0 ads.example # note").
	if i := strings.Index(line, " #"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	} else if i := strings.Index(line, "\t#"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if strings.Contains(line, "#") {
		return "", false, false
	}
	switch {
	case strings.HasPrefix(line, "@@"):
		return "", false, true // exception: lists may only block
	case strings.HasPrefix(line, "||"):
		rest := strings.TrimPrefix(line, "||")
		end := strings.IndexAny(rest, "^$/*|")
		if end < 0 {
			return "", false, true
		}
		dom, tail := rest[:end], rest[end:]
		// Only pure domain rules: "||example.com^" (optionally "^|").
		if tail != "^" && tail != "^|" {
			return "", false, true
		}
		return validDomain(dom)
	case strings.ContainsAny(line, "/$="):
		return "", false, true // URL/cosmetic rules are not domain rules
	}
	f := strings.Fields(line)
	switch len(f) {
	case 1:
		return validDomain(strings.TrimPrefix(f[0], "*."))
	default:
		if ip := net.ParseIP(f[0]); ip != nil { // hosts file; may list several names
			// Only the first name is used for blocking (others are aliases on
			// the same line); additional names are rare in blocklists.
			return validDomain(f[1])
		}
		return "", false, false
	}
}

func validDomain(d string) (string, bool, bool) {
	d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
	if localNames[d] {
		return "", false, true
	}
	if d == "" || len(d) > 253 || !strings.Contains(d, ".") || net.ParseIP(d) != nil {
		return "", false, false
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", false, false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", false, false
			}
		}
	}
	return d, true, false
}

// Sample returns one listed domain (for self-tests), or "".
func (s *Set) Sample() string {
	if s == nil {
		return ""
	}
	for d := range s.m {
		return d
	}
	return ""
}
