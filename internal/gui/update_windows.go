package gui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/notify"
	"github.com/caffinatedchicken/Cluckify/internal/update"
	"github.com/caffinatedchicken/Cluckify/internal/version"
)

type updResult struct {
	rel         update.Release
	err         error
	interactive bool
}

var updCh = make(chan updResult, 1)

// checkUpdate asks GitHub in the background. interactive = the user pressed
// the button (always answer); otherwise only a newer release is mentioned.
func (a *App) checkUpdate(interactive bool) {
	if a.updAvail.URL != "" && interactive {
		a.offerUpdate(a.updAvail)
		return
	}
	if a.updBusy {
		return
	}
	a.updBusy = true
	setText(a.dashUpdate, i18n.T("upd.checking"))
	cur := version.Version
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		rel, err := update.Latest(ctx, update.NewClient(), strings.Contains(cur, "-"))
		updCh <- updResult{rel, err, interactive}
	}()
}

// pollUpdate handles a finished check (UI thread, from tick).
func (a *App) pollUpdate() {
	var r updResult
	select {
	case r = <-updCh:
	default:
		return
	}
	a.updBusy = false
	setText(a.dashUpdate, i18n.T("upd.check"))
	switch {
	case r.err != nil:
		if r.interactive {
			msgBox(a.hwnd, fmt.Sprintf(i18n.T("upd.err"), r.err), version.Name, MB_ICONWARNING)
		}
	case update.Newer(version.Version, r.rel.Version):
		a.updAvail = r.rel
		setText(a.dashUpdate, fmt.Sprintf(i18n.T("upd.avail.btn"), r.rel.Version))
		if r.interactive {
			a.offerUpdate(r.rel)
		} else {
			a.notify(notify.Info, "update", version.Name, fmt.Sprintf(i18n.T("upd.avail.note"), r.rel.Version), false)
		}
	default:
		if r.interactive {
			msgBox(a.hwnd, fmt.Sprintf(i18n.T("upd.none"), version.Version), version.Name, MB_ICONINFO)
		}
	}
}

func (a *App) offerUpdate(rel update.Release) {
	kind := ""
	if rel.Prerelease {
		kind = i18n.T("upd.pre")
	}
	if msgBox(a.hwnd, fmt.Sprintf(i18n.T("upd.avail"), rel.Version, kind, version.Version), version.Name, MB_YESNO|MB_ICONINFO) == IDYES {
		if strings.HasPrefix(rel.URL, update.PagePrefix) { // never open anything else
			shellOpen(rel.URL)
		}
	}
}
