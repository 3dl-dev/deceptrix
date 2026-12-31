// Package fit ports the login-usage fitting from src/identity/records.py to Go, so the agent can shape
// its fakes to a laptop's real logins on the machine itself, without the usage shape ever leaving it.
//
// It is NOT a bit-for-bit port: numpy's seeded RNG cannot be reproduced here, so the fakes this draws
// are not identical to Python's for the same seed. The contract is the one that matters for safety --
// the fakes are drawn from the same model (one plausible person inferred from the reals and the general
// prior), so they stay exchangeable with the reals and pass the trained-attacker guard. The deterministic
// parts (the feature transform, the point-to-record map, the never-used posterior, the import cohorts)
// ARE matched to Python exactly, and tested against pinned reference values.
//
// Everything here rests on INVENTED priors (CENTRE/SPREAD/NEVER_USED): no real person's logins have been
// measured. K6 measures the real ones; until then these are the lab's best guess, matched to records.py.
package fit

import (
	"math"
	"sort"
	"time"
)

// Longest bounds a log-seconds coordinate (about nine years) and the number of uses. From records.py.
const Longest = 19.5

// Centre and spreadDiag are what is known of people in general, in log units:
// [seconds since last use, seconds from first to last use, times used]. SPREAD is diagonal, scaled by
// (SEEN-4) as in records.py (diag([4.0, 0.8, 2.2]) * 2 == [8.0, 1.6, 4.4]).
var (
	Centre     = [3]float64{11.5, 16.8, 3.2}
	spreadDiag = [3]float64{8.0, 1.6, 4.4}
)

// Seen and Sure say how much the general prior counts against the logins at hand. From records.py.
const (
	Seen = 6.0
	Sure = 0.5
)

// NEVER_USED Beta prior on the fraction of saved-but-never-used logins (mean 0.2). INVENTED.
const (
	neverA = 1.0
	neverB = 4.0
)

// A bulk import saves many logins on one day. At least cohortMin never-used logins created within
// cohortWindow of each other are read as one such event. From records.py.
const (
	cohortWindow = 2 * 24 * time.Hour
	cohortMin    = 3
)

// Record is one saved login's usage shape, mirroring records.Record. A never-used login has
// LastUsed == CreatedAt and TimesUsed == 0, exactly as the Python reference represents it.
type Record struct {
	Service   string
	CreatedAt time.Time
	LastUsed  time.Time
	TimesUsed int
}

// Cohort is one detected bulk-import event among never-used logins.
type Cohort struct {
	Start       time.Time
	SpanSeconds float64
	Size        int
}

// pyRound rounds half to even, matching Python's round(), so the microsecond conversions below land on
// the same integer microsecond as records.py.
func pyRound(x float64) int64 {
	f := math.Floor(x)
	diff := x - f
	switch {
	case diff < 0.5:
		return int64(f)
	case diff > 0.5:
		return int64(f) + 1
	default: // exactly .5: round to even
		n := int64(f)
		if n%2 == 0 {
			return n
		}
		return n + 1
	}
}

// logs is _logs(record, now): idle time, time in use, and times used, each in log units (log of at
// least 1 second / 1 use). Called only on used records (or, as a fallback, all of them).
func logs(r Record, now time.Time) [3]float64 {
	idle := now.Sub(r.LastUsed).Seconds()
	used := r.LastUsed.Sub(r.CreatedAt).Seconds()
	return [3]float64{
		math.Log(math.Max(idle, 1)),
		math.Log(math.Max(used, 1)),
		math.Log(math.Max(float64(r.TimesUsed), 1)),
	}
}

// recordFromPoint is _record(service, point, now, never_used): a point in log space back to a dated,
// counted login. A never-used login is made as old as any other (age = idle + used), not piled near now.
func recordFromPoint(service string, point [3]float64, now time.Time, neverUsed bool) Record {
	exp := func(x float64) float64 { return math.Exp(math.Min(x, Longest)) }
	idle, used, times := exp(point[0]), exp(point[1]), exp(point[2])

	if neverUsed {
		created := now.Add(-time.Duration(pyRound((idle+used)*1e6)) * time.Microsecond)
		return Record{service, created, created, 0}
	}
	last := now.Add(-time.Duration(pyRound(idle*1e6)) * time.Microsecond)
	created := last.Add(-time.Duration(pyRound(math.Max(used, 60)*1e6)) * time.Microsecond)
	t := pyRound(times)
	if t < 1 {
		t = 1
	}
	return Record{service, created, last, int(t)}
}

// theta is the NEVER_USED prior's posterior mean given the reals: (a + never) / (a + b + total),
// smoothed so a small sample never hard-forces 0% or 100%.
func theta(total, never int) float64 {
	return (neverA + float64(never)) / (neverA + neverB + float64(total))
}

// cohorts is _cohorts(reals): the bulk-import events among never-used logins, as (earliest created,
// span in seconds, size) per event. Spread logins form no cohort, so this is empty unless a real store
// actually has an import batch.
func cohorts(never []Record) []Cohort {
	order := append([]Record(nil), never...)
	sort.SliceStable(order, func(i, j int) bool { return order[i].CreatedAt.Before(order[j].CreatedAt) })

	var groups [][]Record
	var cur []Record
	flush := func() {
		if len(cur) >= cohortMin {
			groups = append(groups, cur)
		}
	}
	for _, r := range order {
		if len(cur) > 0 && r.CreatedAt.Sub(cur[len(cur)-1].CreatedAt) <= cohortWindow {
			cur = append(cur, r)
		} else {
			flush()
			cur = []Record{r}
		}
	}
	flush()

	out := make([]Cohort, 0, len(groups))
	for _, g := range groups {
		span := g[len(g)-1].CreatedAt.Sub(g[0].CreatedAt).Seconds()
		out = append(out, Cohort{g[0].CreatedAt, span, len(g)})
	}
	return out
}
