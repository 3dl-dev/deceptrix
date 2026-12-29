// Package store reads a laptop's login stores to survey them (3.1). It reads no names and no secrets:
// a survey is counts only, and the usage shape is dates and counts. The shipped agent is this Go program;
// the Python modules under src/identity are the reference it matches on shared store files.
package store

import "time"

// Survey is what the agent reports to the controller for one store: counts only, never names or secrets.
type Survey struct {
	Store   string `json:"store"`
	InUse   bool   `json:"in_use"`   // at least one entry of the person's own (not one of ours)
	Entries int    `json:"entries"`  // count of the person's own entries (ours subtracted)
}

// Entry is one entry's usage shape. It never leaves the laptop; it feeds the agent's own fitting.
type Entry struct {
	CreatedAt time.Time  `json:"created_at"`
	LastUsed  *time.Time `json:"last_used"` // nil when never used
	TimesUsed int        `json:"times_used"`
}

// Edge stores times as microseconds since 1601-01-01 UTC. The gap to the Unix epoch is a fixed constant;
// converting through time.Duration would overflow (the span is >292 years, Duration's int64-nanosecond
// limit), so convert via Unix microseconds instead.
const chromeToUnixMicros = 11644473600_000000 // seconds from 1601-01-01 to 1970-01-01, in microseconds

func fromChrome(micros int64) time.Time {
	return time.UnixMicro(micros - chromeToUnixMicros).UTC()
}
