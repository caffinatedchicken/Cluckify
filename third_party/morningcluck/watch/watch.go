// Package watch runs a read-only watch and finds the papers it produced.
// It is used by cmd/cluck and by CLUCKIFY's "Morning paper" page; both
// share the same data folder, so either can print the other's nights.
package watch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/caffinatedchicken/TheMorningCluck/collect"
	"github.com/caffinatedchicken/TheMorningCluck/night"
)

// DataDir is %LOCALAPPDATA%\TheMorningCluck (the user cache dir elsewhere).
func DataDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "TheMorningCluck"), nil
}

// NightsDir is where night files and papers are kept (created if missing).
func NightsDir() (string, error) {
	d, err := DataDir()
	if err != nil {
		return "", err
	}
	d = filepath.Join(d, "nights")
	return d, os.MkdirAll(d, 0o700)
}

// Options for one watch.
type Options struct {
	Every   time.Duration // between snapshots, at least 1 s
	StopAt  time.Time     // zero = until Stop is closed
	Version string        // written into the night file
	// Progress is called after every snapshot (snapshots, new things).
	Progress func(snaps, news int)
}

// Run watches until StopAt or until stop is closed, writing a new night
// file. It returns the file path and why it ended.
func Run(opt Options, stop <-chan struct{}) (path, reason string, err error) {
	if opt.Every < time.Second {
		return "", "", errors.New("interval must be at least 1s")
	}
	dir, err := NightsDir()
	if err != nil {
		return "", "", err
	}
	start := time.Now()
	path = filepath.Join(dir, start.Format("2006-01-02_150405")+".jsonl")
	w, err := night.Create(path)
	if err != nil {
		return "", "", err
	}
	defer w.Close()
	if err := w.Write(night.Record{T: start, K: night.KindWatch, Interval: opt.Every.String(), Version: opt.Version, Admin: collect.Elevated()}); err != nil {
		return path, "", err
	}

	col := collect.New()
	var d night.Differ
	var last, lastTick time.Time
	snaps, news := 0, 0
	take := func() error {
		s, err := col.Take()
		now := s.T
		if now.IsZero() {
			now = time.Now()
		}
		var recs []night.Record
		// Wall-clock gap: the PC slept, hibernated or the process was paused.
		if !last.IsZero() {
			if gap := now.Round(0).Sub(last.Round(0)); gap > 3*opt.Every {
				recs = append(recs, night.Record{T: now, K: night.KindGap, Secs: int64(gap.Seconds())})
			}
		}
		last = now
		if err != nil {
			recs = append(recs, night.Record{T: now, K: night.KindError, Note: err.Error()})
		} else {
			snaps++
			nr := d.Next(s)
			if snaps > 1 {
				news += len(nr)
			}
			recs = append(recs, nr...)
		}
		if now.Sub(lastTick) >= time.Minute {
			recs = append(recs, night.Record{T: now, K: night.KindTick})
			lastTick = now
		}
		if opt.Progress != nil {
			opt.Progress(snaps, news)
		}
		return w.Write(recs...)
	}

	if err := take(); err != nil {
		return path, "", err
	}
	tick := time.NewTicker(opt.Every)
	defer tick.Stop()
	for reason == "" {
		select {
		case <-stop:
			reason = "stopped by you"
		case <-tick.C:
			if !opt.StopAt.IsZero() && !time.Now().Before(opt.StopAt) {
				reason = "reached the end time"
				continue
			}
			if err := take(); err != nil {
				return path, "", err
			}
		}
	}
	return path, reason, w.Write(night.Record{T: time.Now(), K: night.KindEnd, Note: reason})
}

// Latest returns the newest night file.
func Latest() (string, error) {
	dir, err := NightsDir()
	if err != nil {
		return "", err
	}
	m, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		return "", err
	}
	if len(m) == 0 {
		return "", errors.New("no nights recorded yet")
	}
	sort.Strings(m) // names are timestamps
	return m[len(m)-1], nil
}

// Paper renders the paper for a night file and saves it as .txt next to it.
func Paper(path string) (text, saved string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	res, err := night.Read(f)
	f.Close()
	if err != nil {
		return "", "", err
	}
	text = night.Render(night.Summarize(res))
	saved = strings.TrimSuffix(path, ".jsonl") + ".txt"
	if err := os.WriteFile(saved, []byte(strings.ReplaceAll(text, "\n", "\r\n")), 0o600); err != nil {
		return text, "", fmt.Errorf("save paper: %w", err)
	}
	return text, saved, nil
}
