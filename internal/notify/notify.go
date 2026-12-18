// Package notify decides which notifications reach the user and when.
//
// Categories are configured separately. Critical warnings – lost protection,
// failed enforcement, security integrity – are on by default and do not
// depend on the ordinary categories. Repeated notifications with the same
// key are grouped: the first is shown, repeats within the window are
// counted and shown once as a summary, and pop-ups keep a minimum gap so a
// burst never floods the screen. Critical notices jump the queue.
//
// The package only decides; the GUI shows the pop-ups and keeps unresolved
// critical warnings on the dashboard (a pop-up alone is easy to miss).
package notify

import "time"

// Category of a notification.
type Category string

const (
	Info     Category = "info"     // confirmations, list updates, hints
	Blocked  Category = "blocked"  // individual refused connections
	Security Category = "security" // quarantine, LEARNING, kill switch restored, errors
	Critical Category = "critical" // lost protection, failed enforcement, integrity
)

// Prefs says which categories may show pop-ups.
type Prefs struct {
	Info, Blocked, Security, Critical bool
}

// Allows reports whether c may show a pop-up.
func (p Prefs) Allows(c Category) bool {
	switch c {
	case Info:
		return p.Info
	case Blocked:
		return p.Blocked
	case Security:
		return p.Security
	case Critical:
		return p.Critical
	}
	return false
}

// Notice is one notification.
type Notice struct {
	Cat   Category
	Key   string // grouping key: same key = same kind of event
	Title string
	Text  string
	Warn  bool
}

// Defaults for the grouper.
const (
	DefaultWindow = time.Minute
	DefaultGap    = 4 * time.Second
	maxQueue      = 16
)

// Grouper groups repeated notices and paces pop-ups. Not safe for
// concurrent use (the GUI calls it from its one thread).
type Grouper struct {
	Window time.Duration // repeats of a key within this window are grouped
	Gap    time.Duration // minimum time between two pop-ups
	// Summary formats the notice shown for n grouped repeats of last.
	Summary func(last Notice, n int) Notice

	lastAt    map[string]time.Time
	rep       map[string]int
	repNotice map[string]Notice
	queue     []Notice
	shownAt   time.Time
	Dropped   int // non-critical notices dropped because the queue was full
}

// New returns a grouper with the default window and gap.
func New(summary func(Notice, int) Notice) *Grouper {
	return &Grouper{Window: DefaultWindow, Gap: DefaultGap, Summary: summary}
}

func (g *Grouper) init() {
	if g.lastAt == nil {
		g.lastAt, g.rep, g.repNotice = map[string]time.Time{}, map[string]int{}, map[string]Notice{}
	}
}

// Add queues n, or counts it as a repeat if its key was queued within the
// window.
func (g *Grouper) Add(n Notice, now time.Time) {
	g.init()
	if t, ok := g.lastAt[n.Key]; ok && now.Sub(t) < g.Window {
		g.rep[n.Key]++
		g.repNotice[n.Key] = n
		return
	}
	g.lastAt[n.Key] = now
	g.enqueue(n)
}

func (g *Grouper) enqueue(n Notice) {
	if n.Cat == Critical {
		// After the critical notices already waiting, before the rest.
		i := 0
		for i < len(g.queue) && g.queue[i].Cat == Critical {
			i++
		}
		g.queue = append(g.queue[:i], append([]Notice{n}, g.queue[i:]...)...)
	} else {
		g.queue = append(g.queue, n)
	}
	for len(g.queue) > maxQueue {
		// Drop the oldest non-critical notice; critical ones are never dropped.
		dropped := false
		for i := len(g.queue) - 1; i >= 0; i-- {
			if g.queue[i].Cat != Critical {
				g.queue = append(g.queue[:i], g.queue[i+1:]...)
				g.Dropped++
				dropped = true
				break
			}
		}
		if !dropped {
			break
		}
	}
}

// Next returns the notice to show now, if any. Call it regularly (every
// GUI tick): it also releases the summaries of grouped repeats.
func (g *Grouper) Next(now time.Time) (Notice, bool) {
	g.init()
	for k, n := range g.rep {
		if n > 0 && now.Sub(g.lastAt[k]) >= g.Window {
			last := g.repNotice[k]
			s := last
			if g.Summary != nil {
				s = g.Summary(last, n)
			}
			g.enqueue(s)
			g.lastAt[k] = now // the summary opens a new window
			g.rep[k] = 0
			delete(g.repNotice, k)
		}
	}
	if len(g.queue) == 0 || (!g.shownAt.IsZero() && now.Sub(g.shownAt) < g.Gap) {
		return Notice{}, false
	}
	n := g.queue[0]
	g.queue = g.queue[1:]
	g.shownAt = now
	return n, true
}

// Pending reports how many notices are waiting (queued, or repeats not yet
// summarized).
func (g *Grouper) Pending() int {
	n := len(g.queue)
	for _, r := range g.rep {
		if r > 0 {
			n++
		}
	}
	return n
}
