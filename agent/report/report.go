// Package report assembles the agent's survey of one browser profile into "what a thief would find":
// the per-store counts (never names or secrets), aggregated. It is the Round-3 agent's read side (3.1).
package report

import (
	"os"
	"path/filepath"

	"deceptrix/agent/store"
)

// Report is the whole survey of a profile: one Survey per store present, plus rollups.
type Report struct {
	Stores       []store.Survey `json:"stores"`
	TotalEntries int            `json:"total_entries"`
	AnyInUse     bool           `json:"any_in_use"`
}

// Survey reads the stores a thief would hit in an Edge profile dir (the one holding "Login Data" and
// "Network/Cookies"). A store whose file is absent is skipped, not an error: the report states what is
// there. The controller passes no planted ids here, so a plain survey counts everything a thief sees.
func Survey(profileDir string) (Report, error) {
	var r Report
	add := func(s store.Survey) {
		r.Stores = append(r.Stores, s)
		r.TotalEntries += s.Entries
		if s.InUse {
			r.AnyInUse = true
		}
	}

	if p := filepath.Join(profileDir, "Login Data"); exists(p) {
		s, err := store.SurveyPasswords(p, nil)
		if err != nil {
			return r, err
		}
		add(s)
	}
	if p := filepath.Join(profileDir, "Network", "Cookies"); exists(p) {
		s, err := store.SurveyCookies(p, nil)
		if err != nil {
			return r, err
		}
		add(s)
	}
	return r, nil
}

// SurveyWithCredentials is Survey plus the Credential Manager store, when a lister is given (nil skips
// it, as off Windows). Credential Manager is name-keyed, so the agent passes our planted target names as
// oursCreds; they are matched transiently in-process and never leave the machine (CONTRACTS §1).
func SurveyWithCredentials(profileDir string, creds store.CredLister, oursCreds []string) (Report, error) {
	r, err := Survey(profileDir)
	if err != nil {
		return r, err
	}
	if creds != nil {
		s, err := store.SurveyCredentials(creds, oursCreds)
		if err != nil {
			return r, err
		}
		r.Stores = append(r.Stores, s)
		r.TotalEntries += s.Entries
		if s.InUse {
			r.AnyInUse = true
		}
	}
	return r, nil
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
