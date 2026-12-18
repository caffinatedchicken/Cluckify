//go:build windows

package gui

import (
	"fmt"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/notify"
)

// notifier returns the grouper that paces pop-ups (created on first use).
func (a *App) notifier() *notify.Grouper {
	if a.notes == nil {
		a.notes = notify.New(func(last notify.Notice, n int) notify.Notice {
			last.Title = fmt.Sprintf(i18n.T("notify.repeated"), last.Title, n)
			return last
		})
	}
	return a.notes
}

// prefs returns the user's notification categories.
func (a *App) prefs() notify.Prefs {
	c := a.cfg.UI.Categories()
	return notify.Prefs{Info: c.Info, Blocked: c.Blocked, Security: c.Security, Critical: c.Critical}
}

// notify shows a pop-up in category cat if the user allows that category.
// Repeats of key within a minute are grouped into one summary, and pop-ups
// are paced so bursts never flood the screen. Critical warnings are also
// kept on the dashboard until resolved – this is only the pop-up.
func (a *App) notify(cat notify.Category, key, title, text string, warn bool) {
	if !a.prefs().Allows(cat) {
		return
	}
	g := a.notifier()
	now := time.Now()
	g.Add(notify.Notice{Cat: cat, Key: key, Title: title, Text: text, Warn: warn}, now)
	if n, ok := g.Next(now); ok { // immediate when nothing else is waiting
		a.balloon(n.Title, n.Text, n.Warn)
	}
}
