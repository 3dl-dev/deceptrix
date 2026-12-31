package fit

import (
	"math"
	"testing"
	"time"
)

// now matches the fixture used to pin the reference values from src/identity/records.py.
var now = time.Date(2026, 12, 26, 20, 0, 0, 0, time.UTC)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return v.UTC()
}

// logs() is the 3-feature transform _logs(record, now): log-seconds idle, log-seconds in use, log times.
// Reference values come from records.py on the identical record (tolerance for float transcendentals).
func TestLogsMatchesPython(t *testing.T) {
	r := Record{"svc", now.AddDate(0, 0, -400), now.AddDate(0, 0, -10), 37}
	got := logs(r, now)
	want := [3]float64{13.669328047786193, 17.33288969391584, 3.6109179126442243}
	for i := range want {
		if math.Abs(got[i]-want[i]) > 1e-9 {
			t.Errorf("logs[%d] = %.15g, want %.15g", i, got[i], want[i])
		}
	}
}

// record() is _record(service, point, now, never_used): a point in log space back to created/last/times.
// Must match Python to microsecond precision, since timestamps are what a thief sorts on.
func TestRecordFromPointMatchesPython(t *testing.T) {
	pt := [3]float64{11.5, 16.8, 3.2}

	used := recordFromPoint("svc", pt, now, false)
	if wc := mustTime(t, "2026-05-10T19:08:01.570491Z"); !used.CreatedAt.Equal(wc) {
		t.Errorf("used.CreatedAt = %s, want %s", used.CreatedAt.Format(time.RFC3339Nano), wc.Format(time.RFC3339Nano))
	}
	if wl := mustTime(t, "2026-12-25T16:34:44.228989Z"); !used.LastUsed.Equal(wl) {
		t.Errorf("used.LastUsed = %s, want %s", used.LastUsed.Format(time.RFC3339Nano), wl.Format(time.RFC3339Nano))
	}
	if used.TimesUsed != 25 {
		t.Errorf("used.TimesUsed = %d, want 25", used.TimesUsed)
	}

	never := recordFromPoint("svc", pt, now, true)
	wc := mustTime(t, "2026-05-10T19:08:01.570491Z")
	if !never.CreatedAt.Equal(wc) || !never.LastUsed.Equal(wc) {
		t.Errorf("never created/last = %s / %s, want both %s",
			never.CreatedAt.Format(time.RFC3339Nano), never.LastUsed.Format(time.RFC3339Nano), wc.Format(time.RFC3339Nano))
	}
	if never.TimesUsed != 0 {
		t.Errorf("never.TimesUsed = %d, want 0", never.TimesUsed)
	}
}

// theta() is the NEVER_USED Beta prior's posterior mean given the reals: (a + never) / (a + b + total).
func TestThetaPosteriorMean(t *testing.T) {
	cases := []struct {
		total, never int
		want         float64
	}{
		{10, 3, 0.26666666666666666},
		{100, 20, 0.2},
		{1, 1, 0.3333333333333333},
		{5, 0, 0.1},
	}
	for _, c := range cases {
		if got := theta(c.total, c.never); math.Abs(got-c.want) > 1e-15 {
			t.Errorf("theta(total=%d, never=%d) = %.17g, want %.17g", c.total, c.never, got, c.want)
		}
	}
}

// cohorts() finds bulk-import events: >=COHORT_MIN never-used logins created within COHORT_WINDOW.
func TestCohortsMatchesPython(t *testing.T) {
	base := now.AddDate(0, 0, -200)
	never := []Record{
		{"a", base, base, 0},
		{"b", base.Add(5 * time.Hour), base.Add(5 * time.Hour), 0},
		{"c", base.Add(24 * time.Hour), base.Add(24 * time.Hour), 0},
		{"d", base.AddDate(0, 0, 50), base.AddDate(0, 0, 50), 0},
		{"e", base.AddDate(0, 0, 90), base.AddDate(0, 0, 90), 0},
	}
	got := cohorts(never)
	if len(got) != 1 {
		t.Fatalf("got %d cohorts, want 1: %+v", len(got), got)
	}
	wantStart := mustTime(t, "2026-06-09T20:00:00Z")
	if !got[0].Start.Equal(wantStart) {
		t.Errorf("cohort start = %s, want %s", got[0].Start.Format(time.RFC3339Nano), wantStart.Format(time.RFC3339Nano))
	}
	if got[0].SpanSeconds != 86400.0 {
		t.Errorf("cohort span = %v, want 86400", got[0].SpanSeconds)
	}
	if got[0].Size != 3 {
		t.Errorf("cohort size = %d, want 3", got[0].Size)
	}
}

// Fewer than COHORT_MIN, or too spread out, is left to chance: no cohort.
func TestCohortsNoneWhenScattered(t *testing.T) {
	base := now.AddDate(0, 0, -200)
	never := []Record{
		{"a", base, base, 0},
		{"b", base.AddDate(0, 0, 10), base.AddDate(0, 0, 10), 0},
		{"c", base.AddDate(0, 0, 20), base.AddDate(0, 0, 20), 0},
	}
	if got := cohorts(never); len(got) != 0 {
		t.Errorf("got %d cohorts, want 0: %+v", len(got), got)
	}
}

// records.py derives SPREAD as diag([4.0, 0.8, 2.2]) * (SEEN - 4). Go hardcodes the product in spreadDiag;
// this pins the relationship so that if Seen is ever changed here, spreadDiag must be re-derived to match
// (Python would track it automatically). From the summary: diag([4,0.8,2.2]) * (6-4) == [8,1.6,4.4].
func TestSpreadDiagTracksSeen(t *testing.T) {
	base := [3]float64{4.0, 0.8, 2.2}
	for i := range base {
		want := base[i] * (Seen - 4)
		if spreadDiag[i] != want {
			t.Errorf("spreadDiag[%d] = %v, want base[%d]*(Seen-4) = %v*%v = %v; Seen changed -> re-derive spreadDiag from records.py SPREAD",
				i, spreadDiag[i], i, base[i], Seen-4, want)
		}
	}
}
