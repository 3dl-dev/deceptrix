package store

// Credential Manager is a name-keyed store: its native handle IS the target name, so unlike the
// integer-keyed passwords and cookies stores, the survey must read target names to subtract ours. Per
// CONTRACTS §1 (name-keyed clarification, A+B 2026-12-29) it reads them TRANSIENTLY, in-process only, to
// match the `ours` set, then discards them: it reports and exfiltrates only {store, in_use, entries},
// never a name or a secret. The §6 confidentiality posture is unchanged -- nothing new leaves the machine.

// CredLister returns the target names currently in Credential Manager. The Windows build wraps
// CredEnumerateW; tests inject a stub. It must read target names only, never a credential blob.
type CredLister func() ([]string, error)

// SurveyCredentials counts the person's own Credential Manager entries, subtracting our planted targets
// (ours, by name). The names are used only to match and are never persisted, logged or returned.
func SurveyCredentials(list CredLister, ours []string) (Survey, error) {
	names, err := list()
	if err != nil {
		return Survey{}, err
	}
	skip := make(map[string]bool, len(ours))
	for _, o := range ours {
		skip[o] = true
	}
	n := 0
	for _, name := range names {
		if !skip[name] {
			n++
		}
	}
	return Survey{Store: "credential_manager", InUse: n > 0, Entries: n}, nil
}
