package gui

import (
	"fmt"
	"os"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/version"
)

const settingsFilter = "CLUCKIFY settings (*.json)\x00*.json\x00All files (*.*)\x00*.*\x00"

// exportSettings saves the whole setup to one file (no passwords).
func (a *App) exportSettings() {
	path, ok := fileDialogFilter(a.hwnd, true, i18n.T("cfg.export"), "cluckify-settings-"+time.Now().Format("2006-01-02")+".json", settingsFilter, "json")
	if !ok {
		return
	}
	b, err := a.d.Store.ExportAll()
	if err == nil {
		err = os.WriteFile(path, b, 0o600)
	}
	if err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONWARNING)
		return
	}
	msgBox(a.hwnd, fmt.Sprintf(i18n.T("cfg.export.ok"), path), version.Name, MB_ICONINFO)
}

// importSettings replaces the setup with a file, after a check, a
// confirmation and a backup of the current settings. Takes effect after a
// restart of CLUCKIFY.
func (a *App) importSettings() {
	path, ok := fileDialogFilter(a.hwnd, false, i18n.T("cfg.import"), "", settingsFilter, "json")
	if !ok {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONWARNING)
		return
	}
	c, err := config.ParseImport(b)
	if err != nil {
		msgBox(a.hwnd, fmt.Sprintf(i18n.T("cfg.import.bad"), err), i18n.T("err"), MB_ICONWARNING)
		return
	}
	q := fmt.Sprintf(i18n.T("cfg.import.confirm"), path, len(c.Profiles), len(c.Endpoints), len(c.Lists), len(c.RememberedLocks))
	if msgBox(a.hwnd, q, version.Name, MB_YESNO|MB_ICONWARNING) != IDYES {
		return
	}
	bk, err := a.d.Store.BackupCurrent("before-import")
	if err != nil {
		msgBox(a.hwnd, fmt.Sprintf(i18n.T("cfg.import.nobackup"), err), i18n.T("err"), MB_ICONWARNING)
		return
	}
	if err := a.d.Store.Update(c); err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONWARNING)
		return
	}
	// The open window still holds the old settings; saving them would undo
	// the import. So CLUCKIFY closes and is started again by the user.
	a.cfg = a.d.Store.Get()
	msgBox(a.hwnd, fmt.Sprintf(i18n.T("cfg.import.ok"), bk), version.Name, MB_ICONINFO)
	a.exit()
}
