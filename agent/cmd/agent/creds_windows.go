//go:build windows

package main

import "deceptrix/agent/store"

// On Windows the survey includes Credential Manager, read via CredEnumerateW.
func credLister() store.CredLister { return store.WindowsCredLister }
