package gui

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/version"
	"github.com/caffinatedchicken/TheMorningCluck/watch"
)

// The Morning Cluck page: start a read-only watch from CLUCKIFY and read
// the paper here. Same engine and data folder as cluck.exe.
type cluckPage struct {
	note, status                HWND
	dur, start, show, open, out HWND

	running bool
	since   time.Time
	until   time.Time
	stop    chan struct{}
	snaps   atomic.Int64
	news    atomic.Int64
	done    chan cluckDone
}

type cluckDone struct {
	path, reason string
	err          error
}

var cluckDurations = []time.Duration{15 * time.Minute, time.Hour, 3 * time.Hour, 0}

func (a *App) buildCluck() {
	T := i18n.T
	c := &a.cluck
	c.note = a.label(T("cluck.note"), roleMuted)
	c.dur = a.combo([]string{T("cluck.d15"), T("cluck.d1h"), T("cluck.d3h"), T("cluck.dstop")}, 2, nil)
	c.start = a.button(T("cluck.start"), rolePrimary, a.toggleCluck)
	c.show = a.button(T("cluck.show"), roleButton, func() { a.showPaper("") })
	c.open = a.button(T("cluck.folder"), roleButton, func() {
		if d, err := watch.NightsDir(); err == nil {
			shellOpen(d)
		}
	})
	c.status = a.label(T("cluck.idle"), roleText)
	c.out = a.edit("", ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL|WS_VSCROLL|WS_HSCROLL)
	send(c.out, WM_SETFONT, a.fontMono, 1)
	c.done = make(chan cluckDone, 1)
}

func (a *App) layoutCluck(x0, y, cw, ch int) {
	S := a.S
	c := &a.cluck
	move(c.note, x0, y, cw, S(44))
	yy := y + S(50)
	move(c.dur, x0, yy+S(2), S(170), S(200))
	move(c.start, x0+S(180), yy, S(170), S(32))
	move(c.show, x0+S(360), yy, S(190), S(32))
	move(c.open, x0+S(560), yy, S(170), S(32))
	yy += S(42)
	move(c.status, x0, yy, cw, S(24))
	yy += S(32)
	move(c.out, x0, yy, cw, max(ch-(yy-y), S(80)))
}

func (a *App) toggleCluck() {
	c := &a.cluck
	if c.running {
		close(c.stop)
		setText(c.start, i18n.T("cluck.stopping"))
		return
	}
	d := cluckDurations[max(comboSel(c.dur), 0)]
	c.running, c.since, c.until = true, time.Now(), time.Time{}
	if d > 0 {
		c.until = c.since.Add(d)
	}
	c.snaps.Store(0)
	c.news.Store(0)
	c.stop = make(chan struct{})
	setText(c.start, i18n.T("cluck.stop"))
	opt := watch.Options{Every: 5 * time.Second, StopAt: c.until, Version: "(via CLUCKIFY " + version.Version + ")",
		Progress: func(snaps, news int) { c.snaps.Store(int64(snaps)); c.news.Store(int64(news)) }}
	stop, done := c.stop, c.done
	go func() {
		path, reason, err := watch.Run(opt, stop)
		done <- cluckDone{path, reason, err}
	}()
	a.cluckStatus()
}

func (a *App) cluckStatus() {
	c := &a.cluck
	if !c.running {
		return
	}
	end := i18n.T("cluck.untilstop")
	if !c.until.IsZero() {
		end = fmt.Sprintf(i18n.T("cluck.until"), c.until.Format("15:04"))
	}
	setText(c.status, fmt.Sprintf(i18n.T("cluck.running"), c.since.Format("15:04"), end, c.snaps.Load(), c.news.Load()))
}

// pollCluck updates the status and shows the paper when a watch ends (UI thread).
func (a *App) pollCluck() {
	c := &a.cluck
	select {
	case r := <-c.done:
		c.running = false
		setText(c.start, i18n.T("cluck.start"))
		if r.err != nil {
			setText(c.status, fmt.Sprintf(i18n.T("cluck.err"), r.err))
			return
		}
		setText(c.status, fmt.Sprintf(i18n.T("cluck.ended"), r.reason))
		a.showPaper(r.path)
	default:
		if a.page == pgCluck {
			a.cluckStatus()
		}
	}
}

func (a *App) showPaper(path string) {
	c := &a.cluck
	if path == "" {
		var err error
		if path, err = watch.Latest(); err != nil {
			setText(c.out, i18n.T("cluck.none"))
			return
		}
	}
	text, _, err := watch.Paper(path)
	if err != nil && text == "" {
		setText(c.out, err.Error())
		return
	}
	setText(c.out, strings.ReplaceAll(text, "\n", "\r\n"))
	if a.page != pgCluck {
		a.showPage(pgCluck)
	}
}

// stopCluck ends a running watch cleanly (called when CLUCKIFY exits).
func (a *App) stopCluck() {
	c := &a.cluck
	if c.running {
		close(c.stop)
		select {
		case <-c.done:
		case <-time.After(2 * time.Second):
		}
		c.running = false
	}
}
