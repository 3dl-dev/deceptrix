//go:build !windows

package main

import "deceptrix/agent/store"

// Off Windows there is no Credential Manager, so the survey covers the browser stores only.
func credLister() store.CredLister { return nil }
