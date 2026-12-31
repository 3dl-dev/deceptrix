package fit

import (
	"fmt"
	"math"
	"testing"
	"time"
)

func names(n int) []string {
	s := make([]string, n)
	for i := range s {
		s[i] = fmt.Sprintf("svc%d", i)
	}
	return s
}

func recordsEqual(a, b []Record) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Service != b[i].Service || !a[i].CreatedAt.Equal(b[i].CreatedAt) ||
			!a[i].LastUsed.Equal(b[i].LastUsed) || a[i].TimesUsed != b[i].TimesUsed {
			return false
		}
	}
	return true
}

// A fit must be reproducible: same reals, secret, services and now give byte-for-byte the same fakes,
// so a refresh re-mints the identical set and never leaves a drifting trail.
func TestFakesDeterministic(t *testing.T) {
	secret := []byte("install-secret-0123456789abcdef")
	reals := Person(names(40), secret, now)
	a := Fakes(reals, names(60), secret, now, Unlimited)
	b := Fakes(reals, names(60), secret, now, Unlimited)
	if !recordsEqual(a, b) {
		t.Fatal("Fakes not deterministic for the same inputs")
	}
	if len(a) != 60 {
		t.Fatalf("got %d fakes, want 60", len(a))
	}
	if !recordsEqual(Person(names(40), secret, now), reals) {
		t.Fatal("Person not deterministic for the same inputs")
	}
}

// Every fake must be a well-formed record: a used one has at least one use, a never-used one has no
// second visit and no count. Both kinds must appear, so times_used == 0 is never itself a tell.
func TestFakesShapeInvariants(t *testing.T) {
	secret := []byte("another-install-secret-aabbccdd")
	reals := Person(names(50), secret, now)
	fakes := Fakes(reals, names(400), secret, now, Unlimited)

	used, neverUsed := 0, 0
	for _, f := range fakes {
		if f.TimesUsed > 0 {
			used++
			if f.LastUsed.Before(f.CreatedAt) {
				t.Errorf("used fake %s: last_used before created", f.Service)
			}
		} else {
			neverUsed++
			if !f.LastUsed.Equal(f.CreatedAt) {
				t.Errorf("never-used fake %s: last_used != created", f.Service)
			}
		}
	}
	if used == 0 || neverUsed == 0 {
		t.Fatalf("want both used and never-used fakes, got used=%d never=%d", used, neverUsed)
	}
	frac := float64(neverUsed) / float64(len(fakes))
	if frac < 0.03 || frac > 0.6 {
		t.Errorf("never-used fraction %.3f outside a plausible band", frac)
	}
}

// most_uses caps the total uses so a flood of weak fakes cannot leave the reals on top.
func TestFakesRespectsMostUses(t *testing.T) {
	secret := []byte("cap-secret-1122334455667788")
	reals := Person(names(30), secret, now)

	// The running total starts at the reals' own uses, so the cap must sit above that; the fakes may add
	// only a little headroom before the list ends (Python breaks before appending a fake that overshoots).
	realTotal := 0
	for _, r := range reals {
		realTotal += r.TimesUsed
	}
	cap := realTotal + 80
	fakes := Fakes(reals, names(500), secret, now, cap)

	total := realTotal
	for _, f := range fakes {
		total += f.TimesUsed
	}
	if total > cap {
		t.Errorf("real+fake uses %d exceed cap %d", total, cap)
	}
	if len(fakes) >= 500 {
		t.Errorf("cap should have stopped the list early, got %d fakes", len(fakes))
	}
}

// A bulk import among the reals (>= COHORT_MIN never-used within COHORT_WINDOW) must be echoed in the
// fakes: some never-used fakes land in the same date window, so the cluster is not plainly real.
func TestFakesReuseImportCohorts(t *testing.T) {
	secret := []byte("cohort-secret-99887766554433")
	base := now.AddDate(0, 0, -300)
	var reals []Record
	for i := 0; i < 12; i++ { // used logins
		created := now.AddDate(0, 0, -200-i*3)
		reals = append(reals, Record{fmt.Sprintf("u%d", i), created, now.AddDate(0, 0, -i), 5 + i})
	}
	for i := 0; i < 5; i++ { // a 5-login import batch, all never used, within one day
		when := base.Add(time.Duration(i) * 4 * time.Hour)
		reals = append(reals, Record{fmt.Sprintf("imp%d", i), when, when, 0})
	}

	// the cohort window bounds, from the never-used reals
	var never []Record
	for _, r := range reals {
		if r.TimesUsed == 0 {
			never = append(never, r)
		}
	}
	co := cohorts(never)
	if len(co) != 1 {
		t.Fatalf("fixture should form exactly one cohort, got %d", len(co))
	}
	winStart := co[0].Start
	winEnd := co[0].Start.Add(time.Duration(co[0].SpanSeconds) * time.Second)

	fakes := Fakes(reals, names(400), secret, now, Unlimited)
	inWindow := 0
	for _, f := range fakes {
		if f.TimesUsed == 0 && !f.CreatedAt.Before(winStart) && !f.CreatedAt.After(winEnd) {
			inWindow++
		}
	}
	if inWindow == 0 {
		t.Fatal("no never-used fake landed in the reals' import window; cohort reuse did not fire")
	}
}

// --- the exchangeability guard: a linear separator should not beat guessing ---

// fisherAUC trains a Fisher linear discriminant on the 3 log-features separating reals (negative) from
// fakes (positive), then returns the AUC of its projection. If reals and fakes are exchangeable it is
// near 0.5; a real tell (e.g. fakes collapsed onto the reals' own mean) would push it toward 1.
func fisherAUC(t *testing.T, reals, fakes []Record) float64 {
	t.Helper()
	feat := func(rs []Record) []vec3 {
		out := make([]vec3, len(rs))
		for i, r := range rs {
			out[i] = logs(r, now)
		}
		return out
	}
	rf, ff := feat(reals), feat(fakes)

	meanOf := func(xs []vec3) vec3 {
		var m vec3
		for _, x := range xs {
			m[0] += x[0] / float64(len(xs))
			m[1] += x[1] / float64(len(xs))
			m[2] += x[2] / float64(len(xs))
		}
		return m
	}
	mr, mf := meanOf(rf), meanOf(ff)

	var sw mat3
	accScatter := func(xs []vec3, m vec3) {
		for _, x := range xs {
			d := vec3{x[0] - m[0], x[1] - m[1], x[2] - m[2]}
			sw = add3(sw, outer3(d, d))
		}
	}
	accScatter(rf, mr)
	accScatter(ff, mf)
	// ridge for numerical safety, then w = Sw^-1 (mf - mr)
	sw = add3(sw, diag3(vec3{1e-6, 1e-6, 1e-6}))
	w := matVec(inv3(sw), vec3{mf[0] - mr[0], mf[1] - mr[1], mf[2] - mr[2]})

	score := func(x vec3) float64 { return w[0]*x[0] + w[1]*x[1] + w[2]*x[2] }
	rs := make([]float64, len(rf))
	for i, x := range rf {
		rs[i] = score(x)
	}
	fs := make([]float64, len(ff))
	for i, x := range ff {
		fs[i] = score(x)
	}
	// AUC = P(score_fake > score_real), ties count 0.5
	wins := 0.0
	for _, a := range fs {
		for _, b := range rs {
			switch {
			case a > b:
				wins++
			case a == b:
				wins += 0.5
			}
		}
	}
	return wins / float64(len(fs)*len(rs))
}

// The whole safety claim in one test: fakes fit to a person's reals are not linearly separable from
// them. A weak separator (weaker than the trained attacker the Python guard uses) should sit near 0.5.
func TestFakesExchangeableWithReals(t *testing.T) {
	secret := []byte("exchangeability-secret-abcdef01")
	reals := Person(names(500), secret, now)
	fakes := Fakes(reals, names(500), secret, now, Unlimited)

	auc := fisherAUC(t, reals, fakes)
	if math.Abs(auc-0.5) > 0.1 {
		t.Fatalf("Fisher AUC %.3f: reals and fakes are linearly separable (tell present)", auc)
	}
	t.Logf("Fisher LDA AUC reals-vs-fakes = %.3f (near 0.5 = exchangeable)", auc)
}
