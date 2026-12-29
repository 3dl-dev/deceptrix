"""One record per saved login, real or fake. Everything on the laptop that mentions a login is
rendered from its record, so browser history, cookies and saved passwords cannot disagree."""
import math
from dataclasses import dataclass
from datetime import datetime, timedelta

import numpy as np

from world.seed import stream

LONGEST = 19.5          # log seconds, about nine years; also bounds the number of uses
# What is known of people in general, in log units: seconds since last use, seconds from first to last use,
# times used. INVENTED: no real person's logins have been measured. Everything rests on getting this right.
CENTRE = np.array([11.5, 16.8, 3.2])
SEEN, SURE = 6, 0.5                                 # how much this counts against the logins at hand
SPREAD = np.diag([4.0, 0.8, 2.2]) * (SEEN - 4)
# A real store holds some saved-but-never-used logins (imported, or saved and never autofilled). How many
# is a person trait: a Beta prior on that fraction, mean 0.2, INVENTED for the lab and tests (K6 measures
# the real one). person() draws a fraction from it; fakes() reads the same prior's posterior given the
# reals, so real and fake are never-used at matching rates -- otherwise times_used == 0 gives a real away.
NEVER_USED = (1.0, 4.0)


@dataclass(frozen=True)
class Record:
    service: str
    created_at: datetime
    last_used: datetime
    times_used: int


def _logs(record, now):
    # Idle time and time in use, not two dates: whatever is drawn, first use comes before last use.
    idle, used = now - record.last_used, record.last_used - record.created_at
    return [math.log(max(x, 1)) for x in (idle.total_seconds(), used.total_seconds(), record.times_used)]


def _draw_person(rng, centre, sure, seen, spread):
    """One plausible person: the middle and the scatter of their logins, in log units."""
    root = np.linalg.cholesky(np.linalg.inv(spread))
    z = rng.standard_normal((seen, len(centre))) @ root.T
    scatter = np.linalg.inv(z.T @ z)
    return rng.multivariate_normal(centre, scatter / sure), scatter


def _record(service, point, now, never_used=False):
    if never_used:                                      # saved but never used: no second visit, no count.
        idle, used, _ = (math.exp(min(x, LONGEST)) for x in point)      # age is still idle + used, so a
        created = now - timedelta(microseconds=round((idle + used) * 1e6))  # never-used login is as old as
        return Record(service, created, created, 0)                     # any other, not piled near now
    idle, used, times = (math.exp(min(x, LONGEST)) for x in point)
    last = now - timedelta(microseconds=round(idle * 1e6))
    return Record(service, last - timedelta(microseconds=round(max(used, 60) * 1e6)), last, max(1, round(times)))


# A bulk import (a browser migration, a password-manager export) saves many logins on one day. At least
# COHORT_MIN never-used reals created within COHORT_WINDOW of each other are read as one such event; fewer,
# or more spread out, is left to chance. Spread reals form no cohort, so this is a no-op unless a real store
# actually has an import batch.
COHORT_WINDOW = timedelta(days=2)
COHORT_MIN = 3


def _cohorts(reals):
    """Bulk-import events among never-used reals: (earliest created, span in seconds, size) per event."""
    order = sorted(reals, key=lambda r: r.created_at)
    groups, cur = [], []
    for r in order:
        if cur and r.created_at - cur[-1].created_at <= COHORT_WINDOW:
            cur.append(r)
        else:
            if len(cur) >= COHORT_MIN:
                groups.append(cur)
            cur = [r]
    if len(cur) >= COHORT_MIN:
        groups.append(cur)
    return [(g[0].created_at, (g[-1].created_at - g[0].created_at).total_seconds(), len(g)) for g in groups]


def _generator(secret, kind):
    return np.random.default_rng(stream(secret, kind, 0).getrandbits(128))


def person(services, secret, now) -> list[Record]:
    """An invented person's real logins, for the lab and for tests."""
    rng = _generator(secret, "person")
    theta = rng.beta(*NEVER_USED)                       # this person's never-used fraction
    middle, scatter = _draw_person(rng, CENTRE, SURE, SEEN, SPREAD)
    draws = rng.multivariate_normal(middle, scatter, len(services))
    return [_record(s, p, now, never_used=rng.random() < theta) for s, p in zip(services, draws)]


def fakes(real, services, secret, now, most_uses=math.inf) -> list[Record]:
    """Logins this person might equally well have had.

    From the real ones and from what is known of people in general, draw one person they could belong to,
    then draw every fake from that person. If people are as CENTRE and SPREAD say, real and fake are then
    exchangeable: no attacker can beat guessing, not even one trained on this code. Fitting the fakes to
    the real logins' own average instead gives them away, because that average is never quite the person's.
    most_uses: what one person could plausibly do in all; the list ends there, because many weak fakes
    would leave the real logins on top.

    Some real logins are never used (times_used == 0): they carry no usage to fit, and if no fake were
    ever never-used, times_used == 0 would give a real login away. So the never-used fraction is the
    NEVER_USED prior's posterior mean given the reals (smoothed, so a small sample never hard-forces 0% or
    100%), the used reals fit the shape of the used fakes, and each fake is never-used with that probability.

    A bulk import leaves many never-used logins created on one day. If no fake shared that day, the cluster
    would be plainly real. So the reals' own import days (see _cohorts) are reused: a matching share of the
    never-used fakes is scattered across them, over the same spans, in proportion to each day's size, so a
    cluster holds real and fake alike."""
    if not real:
        raise ValueError("no real login to imitate")
    rng = _generator(secret, "logins")
    used = [r for r in real if r.times_used > 0]
    a, b = NEVER_USED                                                    # same prior person() drew from
    theta = (a + len(real) - len(used)) / (a + b + len(real))            # its posterior mean given the reals
    never = [r for r in real if r.times_used == 0]
    cohorts = _cohorts(never)
    in_cohort = sum(c[2] for c in cohorts)
    cohort_share = in_cohort / len(never) if never else 0.0             # of never-used reals, how many imported
    weights = np.array([c[2] for c in cohorts], float)
    weights = weights / weights.sum() if len(cohorts) else weights
    points = np.array(sorted(_logs(r, now) for r in (used or real)))     # fall back if all never-used
    n, mean = len(points), points.mean(0)
    off, sure = points - mean, SURE + n
    spread = SPREAD + off.T @ off + SURE * n / sure * np.outer(mean - CENTRE, mean - CENTRE)
    middle, scatter = _draw_person(rng, (SURE * CENTRE + n * mean) / sure, sure, SEEN + n, spread)
    total, out = sum(r.times_used for r in real), []
    for service, point in zip(services, rng.multivariate_normal(middle, scatter, len(services))):
        if rng.random() < theta:                                        # never used
            if len(cohorts) and rng.random() < cohort_share:            # imported in one of the reals' batches
                start, span, _ = cohorts[rng.choice(len(cohorts), p=weights)]
                when = start + timedelta(seconds=rng.uniform(0, span))
                made = Record(service, when, when, 0)
            else:
                made = _record(service, point, now, never_used=True)    # saved by hand, never used
        else:
            made = _record(service, point, now, never_used=False)
        if total + made.times_used > most_uses:
            break
        total += made.times_used
        out.append(made)
    return out
