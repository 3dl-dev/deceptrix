package fit

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"math/rand/v2"
	"sort"
	"time"
)

// Unlimited is the default cap for Fakes: no ceiling on total uses.
const Unlimited = math.MaxInt

// --- fixed 3x3 / 3-vector linear algebra (the model lives in a 3-D log space) ---

type mat3 [3][3]float64
type vec3 [3]float64

func diag3(d vec3) mat3 { return mat3{{d[0], 0, 0}, {0, d[1], 0}, {0, 0, d[2]}} }

func outer3(a, b vec3) mat3 {
	var m mat3
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			m[i][j] = a[i] * b[j]
		}
	}
	return m
}

func add3(a, b mat3) mat3 {
	var m mat3
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			m[i][j] = a[i][j] + b[i][j]
		}
	}
	return m
}

func scale3(a mat3, s float64) mat3 {
	var m mat3
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			m[i][j] = a[i][j] * s
		}
	}
	return m
}

// matVec is M·v for a lower-triangular or full 3x3 M.
func matVec(m mat3, v vec3) vec3 {
	var r vec3
	for i := 0; i < 3; i++ {
		r[i] = m[i][0]*v[0] + m[i][1]*v[1] + m[i][2]*v[2]
	}
	return r
}

// cholLower returns the lower-triangular L with a == L·Lᵀ for an SPD 3x3.
func cholLower(a mat3) mat3 {
	var l mat3
	l[0][0] = math.Sqrt(a[0][0])
	l[1][0] = a[1][0] / l[0][0]
	l[1][1] = math.Sqrt(a[1][1] - l[1][0]*l[1][0])
	l[2][0] = a[2][0] / l[0][0]
	l[2][1] = (a[2][1] - l[2][0]*l[1][0]) / l[1][1]
	l[2][2] = math.Sqrt(a[2][2] - l[2][0]*l[2][0] - l[2][1]*l[2][1])
	return l
}

// inv3 is the inverse of a 3x3 via the adjugate / determinant.
func inv3(m mat3) mat3 {
	c00 := m[1][1]*m[2][2] - m[1][2]*m[2][1]
	c01 := m[1][2]*m[2][0] - m[1][0]*m[2][2]
	c02 := m[1][0]*m[2][1] - m[1][1]*m[2][0]
	det := m[0][0]*c00 + m[0][1]*c01 + m[0][2]*c02
	inv := 1.0 / det
	return mat3{
		{c00 * inv, (m[0][2]*m[2][1] - m[0][1]*m[2][2]) * inv, (m[0][1]*m[1][2] - m[0][2]*m[1][1]) * inv},
		{c01 * inv, (m[0][0]*m[2][2] - m[0][2]*m[2][0]) * inv, (m[0][2]*m[1][0] - m[0][0]*m[1][2]) * inv},
		{c02 * inv, (m[0][1]*m[2][0] - m[0][0]*m[2][1]) * inv, (m[0][0]*m[1][1] - m[0][1]*m[1][0]) * inv},
	}
}

// --- seeded RNG, derived from the install secret so a fit is reproducible ---

func newRNG(secret []byte, kind string) *rand.Rand {
	h := sha256.Sum256(append(append([]byte(nil), secret...), kind...))
	s1 := binary.LittleEndian.Uint64(h[0:8])
	s2 := binary.LittleEndian.Uint64(h[8:16])
	return rand.New(rand.NewPCG(s1, s2))
}

func stdNormal3(r *rand.Rand) vec3 { return vec3{r.NormFloat64(), r.NormFloat64(), r.NormFloat64()} }

// mvNormal draws from N(mean, cov) via mean + chol(cov)·z.
func mvNormal(r *rand.Rand, mean vec3, cov mat3) vec3 {
	l := cholLower(cov)
	z := matVec(l, stdNormal3(r))
	return vec3{mean[0] + z[0], mean[1] + z[1], mean[2] + z[2]}
}

// drawPerson draws one plausible person: the middle and the scatter of their logins, in log units.
// Mirrors records._draw_person: an inverse-Wishart-style scatter (inv of sum of seen outer products,
// each a draw transformed by chol(inv(spread))), and a normal mean around centre scaled by 1/sure.
func drawPerson(r *rand.Rand, centre vec3, sure float64, seen int, spread mat3) (middle vec3, scatter mat3) {
	root := cholLower(inv3(spread))
	var ztz mat3
	for i := 0; i < seen; i++ {
		zi := matVec(root, stdNormal3(r)) // z[i] = standard_normal @ root.T  == root · n
		ztz = add3(ztz, outer3(zi, zi))
	}
	scatter = inv3(ztz)
	middle = mvNormal(r, centre, scale3(scatter, 1.0/sure))
	return middle, scatter
}

// betaOneFour samples theta ~ Beta(1, 4) via two integer-shape Gamma draws (Gamma(k,1) == -ln of the
// product of k uniforms). Specific to the NEVER_USED=(1,4) prior; a person's own never-used fraction.
func betaOneFour(r *rand.Rand) float64 {
	gamma := func(k int) float64 {
		p := 1.0
		for i := 0; i < k; i++ {
			p *= 1.0 - r.Float64() // in (0,1]
		}
		return -math.Log(p)
	}
	g1, g4 := gamma(1), gamma(4)
	return g1 / (g1 + g4)
}

// Person draws an invented person's real logins, for the lab and for tests only. On a real laptop the
// reals are the person's actual surveyed logins, never this. Mirrors records.person.
func Person(services []string, secret []byte, now time.Time) []Record {
	r := newRNG(secret, "person")
	theta := betaOneFour(r)
	middle, scatter := drawPerson(r, Centre, Sure, int(Seen), diag3(spreadDiag))
	out := make([]Record, 0, len(services))
	for _, s := range services {
		point := mvNormal(r, middle, scatter)
		out = append(out, recordFromPoint(s, point, now, r.Float64() < theta))
	}
	return out
}

func weightedChoice(r *rand.Rand, weights []float64) int {
	sum := 0.0
	for _, w := range weights {
		sum += w
	}
	u := r.Float64() * sum
	acc := 0.0
	for i, w := range weights {
		acc += w
		if u < acc {
			return i
		}
	}
	return len(weights) - 1
}

// Fakes draws logins this person might equally well have had. From the reals and from what is known of
// people in general, it draws one person they could belong to, then draws every fake from that person,
// so real and fake stay exchangeable (no attacker beats guessing). Mirrors records.fakes.
//
// This is NOT numpy-identical to Python: the draws differ for the same secret. The guarantee is the model,
// not the bytes -- the fakes are drawn from the inferred person, never fit to the reals' own empirical
// average (which would give them away). never-used fakes match the reals' never-used rate (theta) and are
// scattered across the reals' own import days (cohorts) so a bulk-import cluster holds real and fake alike.
// mostUses caps the total uses so many weak fakes cannot leave the reals on top (Unlimited for no cap).
func Fakes(real []Record, services []string, secret []byte, now time.Time, mostUses int) []Record {
	if len(real) == 0 {
		panic("fit: no real login to imitate")
	}
	r := newRNG(secret, "logins")

	usedCount := 0
	for _, x := range real {
		if x.TimesUsed > 0 {
			usedCount++
		}
	}
	neverRate := theta(len(real), len(real)-usedCount)

	var never []Record
	for _, x := range real {
		if x.TimesUsed == 0 {
			never = append(never, x)
		}
	}
	cohs := cohorts(never)
	inCohort := 0
	weights := make([]float64, len(cohs))
	for i, c := range cohs {
		inCohort += c.Size
		weights[i] = float64(c.Size)
	}
	cohortShare := 0.0
	if len(never) > 0 {
		cohortShare = float64(inCohort) / float64(len(never))
	}

	// points: the used reals' features (or all, if none used), sorted for a stable ordering.
	base := make([]Record, 0, len(real))
	for _, x := range real {
		if x.TimesUsed > 0 {
			base = append(base, x)
		}
	}
	if len(base) == 0 {
		base = real
	}
	points := make([]vec3, len(base))
	for i, x := range base {
		points[i] = logs(x, now)
	}
	sort.Slice(points, func(i, j int) bool {
		for k := 0; k < 3; k++ {
			if points[i][k] != points[j][k] {
				return points[i][k] < points[j][k]
			}
		}
		return false
	})

	n := float64(len(points))
	var mean vec3
	for _, p := range points {
		mean[0] += p[0] / n
		mean[1] += p[1] / n
		mean[2] += p[2] / n
	}
	var offTOff mat3
	for _, p := range points {
		d := vec3{p[0] - mean[0], p[1] - mean[1], p[2] - mean[2]}
		offTOff = add3(offTOff, outer3(d, d))
	}
	sure := Sure + n
	meanMinusCentre := vec3{mean[0] - Centre[0], mean[1] - Centre[1], mean[2] - Centre[2]}
	spread := add3(add3(diag3(spreadDiag), offTOff),
		scale3(outer3(meanMinusCentre, meanMinusCentre), Sure*n/sure))
	centreAdj := vec3{
		(Sure*Centre[0] + n*mean[0]) / sure,
		(Sure*Centre[1] + n*mean[1]) / sure,
		(Sure*Centre[2] + n*mean[2]) / sure,
	}
	middle, scatter := drawPerson(r, centreAdj, sure, int(Seen)+len(points), spread)

	total := 0
	for _, x := range real {
		total += x.TimesUsed
	}
	out := make([]Record, 0, len(services))
	for _, service := range services {
		point := mvNormal(r, middle, scatter)
		var made Record
		if r.Float64() < neverRate { // never used
			if len(cohs) > 0 && r.Float64() < cohortShare { // imported in one of the reals' batches
				c := cohs[weightedChoice(r, weights)]
				when := c.Start.Add(time.Duration(r.Float64()*c.SpanSeconds*1e6) * time.Microsecond)
				made = Record{service, when, when, 0}
			} else {
				made = recordFromPoint(service, point, now, true)
			}
		} else {
			made = recordFromPoint(service, point, now, false)
		}
		if mostUses != Unlimited && total+made.TimesUsed > mostUses {
			break
		}
		total += made.TimesUsed
		out = append(out, made)
	}
	return out
}
