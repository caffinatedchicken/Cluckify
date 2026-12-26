// Package update asks GitHub whether a newer CLUCKIFY release exists.
//
// It only reads public release metadata: one HTTPS GET to the GitHub API,
// no system proxy, no identifiers beyond a fixed User-Agent. It never
// downloads or installs anything – the user opens the release page. Self-
// installing updates come only with signed releases (BAWK Trust Root).
package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ReleasesURL is the only address this package contacts.
const ReleasesURL = "https://api.github.com/repos/caffinatedchicken/Cluckify/releases?per_page=15"

// PagePrefix is the only kind of page the GUI may open from a result.
const PagePrefix = "https://github.com/caffinatedchicken/Cluckify/releases/"

// Release is one published release.
type Release struct {
	Tag        string // e.g. v0.3.1
	Version    string // tag without the leading v
	URL        string // release page (always starts with PagePrefix)
	Prerelease bool
	Published  time.Time
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	HTMLURL     string    `json:"html_url"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
}

// NewClient returns the HTTP client used for the check: HTTPS only, no
// system proxy, short timeout.
func NewClient() *http.Client {
	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return errors.New("redirect to non-HTTPS URL refused")
			}
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

// Latest returns the newest published release. Pre-releases are included
// only when includePre is true (CLUCKIFY includes them when it is itself a
// pre-release, so rc testers see the next rc).
func Latest(ctx context.Context, c *http.Client, includePre bool) (Release, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ReleasesURL, nil)
	if err != nil {
		return Release{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "CLUCKIFY") // no version, no machine data
	resp, err := c.Do(req)
	if err != nil {
		return Release{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Release{}, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	return pick(io.LimitReader(resp.Body, 2<<20), includePre)
}

func pick(r io.Reader, includePre bool) (Release, error) {
	var list []ghRelease
	if err := json.NewDecoder(r).Decode(&list); err != nil {
		return Release{}, fmt.Errorf("unexpected answer from GitHub: %w", err)
	}
	var best Release
	for _, g := range list {
		if g.Draft || (g.Prerelease && !includePre) {
			continue
		}
		v := strings.TrimPrefix(g.TagName, "v")
		if _, ok := parse(v); !ok || !strings.HasPrefix(g.HTMLURL, PagePrefix) {
			continue // never trust an odd tag or a page outside the project
		}
		if best.Version == "" || Newer(best.Version, v) {
			best = Release{Tag: g.TagName, Version: v, URL: g.HTMLURL, Prerelease: g.Prerelease, Published: g.PublishedAt}
		}
	}
	if best.Version == "" {
		return Release{}, errors.New("no published release found")
	}
	return best, nil
}

type semver struct {
	n   [3]int
	pre []string
}

func parse(v string) (semver, bool) {
	var s semver
	core, pre, hasPre := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return s, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return s, false
		}
		s.n[i] = n
	}
	if hasPre {
		if pre == "" {
			return s, false
		}
		s.pre = strings.Split(pre, ".")
	}
	return s, true
}

// Newer reports whether candidate is a newer version than current
// (semantic versioning: 0.3.0-rc.5 < 0.3.0 < 0.3.1-alpha.1 < 0.3.1).
// Unparseable versions are never newer.
func Newer(current, candidate string) bool {
	a, okA := parse(current)
	b, okB := parse(candidate)
	if !okA || !okB {
		return false
	}
	return compare(b, a) > 0
}

func compare(a, b semver) int {
	for i := range a.n {
		if a.n[i] != b.n[i] {
			return sign(a.n[i] - b.n[i])
		}
	}
	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1 // a release is newer than its pre-releases
	case len(b.pre) == 0:
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		x, y := a.pre[i], b.pre[i]
		xn, ex := strconv.Atoi(x)
		yn, ey := strconv.Atoi(y)
		switch {
		case ex == nil && ey == nil:
			if xn != yn {
				return sign(xn - yn)
			}
		case ex == nil:
			return -1 // numeric identifiers sort before words
		case ey == nil:
			return 1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return sign(len(a.pre) - len(b.pre))
}

func sign(n int) int {
	switch {
	case n > 0:
		return 1
	case n < 0:
		return -1
	}
	return 0
}
