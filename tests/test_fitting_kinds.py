"""1.5 -- the fitting must handle the kinds of saved login a real store actually holds: everyday ones,
ones saved but never used, and ones brought over together in a bulk import. A never-used login carries
times_used == 0; if no fake were ever never-used, that value would give a real login away. A bulk import
leaves many logins created on one day; if no fake shared that day, the cluster would be plainly real.
These tests pin the behaviour on INVENTED data; the true mixes are K6's to measure on a real machine,
which neither session sees.
"""
from datetime import datetime, timedelta, timezone

from identity.passwords import _uses
from identity.records import Record, fakes, person
from identity.traces import history

NOW = datetime(2026, 12, 28, 20, tzinfo=timezone.utc)
NAMES = [f"s{i}.corp.internal" for i in range(200)]


def _reals_with_never_used(k):
    """Five everyday logins and k saved-but-never-used ones."""
    base = NOW - timedelta(days=400)
    everyday = [Record(f"ev{i}.x", base - timedelta(days=i * 30), NOW - timedelta(days=i + 1), 20 + i)
                for i in range(5)]
    never = [Record(f"nu{i}.x", base - timedelta(days=i * 50), base - timedelta(days=i * 50), 0)
             for i in range(k)]
    return everyday + never


def test_fakes_can_be_never_used_so_times_zero_is_not_a_tell():
    made = fakes(_reals_with_never_used(3), NAMES, b"seed", NOW)
    never = [f for f in made if f.times_used == 0]
    assert never, "no fake is ever never-used -- times_used == 0 would give a real login away"
    for f in never:
        assert f.last_used == f.created_at              # never used after it was saved


def test_person_also_produces_never_used_reals():
    # Invented 'reals' must include never-used ones too, or the fix has nothing to bite on in-test.
    reals = person(NAMES, b"person-seed", NOW)
    assert any(r.times_used == 0 for r in reals)
    assert any(r.times_used > 0 for r in reals)


def test_the_never_used_fraction_tracks_the_reals():
    # Each install draws its own never-used rate from the posterior, so average over installs.
    def frac(k):
        rates = []
        for s in range(12):
            made = fakes(_reals_with_never_used(k), NAMES, f"seed{s}".encode(), NOW)
            rates.append(sum(f.times_used == 0 for f in made) / len(made))
        return sum(rates) / len(rates)
    f_many = frac(20)                                   # reals ~80% never-used
    f_few = frac(0)                                     # reals 0% never-used, but not hard-forced to zero
    assert f_many > f_few
    assert 0 < f_few < 0.2                              # a sane floor: some, but far below the many case


def test_a_never_used_login_renders_no_history_and_reads_as_never_used():
    rec = Record("payroll.corp.internal", NOW - timedelta(days=100), NOW - timedelta(days=100), 0)
    rows = history(rec, b"h", NOW, [("/", "Home"), ("/pay", "Pay")], ("/login", "Sign in"))
    assert rows == []                                   # no visits, so no login visit -- guardrail 4

    class _L:                                           # what passwords._uses reads
        record, visits = rec, rows
    uses, last = _uses(_L())
    assert uses == 0 and last == rec.created_at


def _reals_with_import_cluster(size):
    """Five everyday used logins plus a bulk import of `size` never-used logins created the same day."""
    base = NOW - timedelta(days=400)
    everyday = [Record(f"ev{i}.x", base - timedelta(days=i * 30), NOW - timedelta(days=i + 1), 20 + i)
                for i in range(5)]
    day = NOW - timedelta(days=180)
    batch = [Record(f"imp{i}.x", day + timedelta(minutes=i), day + timedelta(minutes=i), 0)
             for i in range(size)]
    return everyday + batch


def _most_clustered(everything, rng, window=timedelta(days=2)):
    """An attacker's pick: the login sharing its created day with the most others (a bulk import stands
    out). Ties are broken at random, so iteration order -- reals happen to be listed first -- cannot leak."""
    order = list(everything)
    rng.shuffle(order)
    def neighbours(r):
        return sum(abs(r.created_at - o.created_at) <= window for o in everything if o is not r)
    return max(order, key=neighbours)


def test_a_real_import_cluster_is_not_a_tell():
    # fakes() reuses the reals' import days, so a cluster holds real and fake alike, not only reals: the
    # cluster-sort attacker drops from near-certain (0.9+ with no reproduction) to close to blind. It does
    # not reach blind -- the never-used rate is smoothed below the reals' own, so the cluster stays a little
    # real-enriched -- which is the same honest small-sample cost as the never-used AUC, left unturned.
    import random
    for size, blind in ((3, 8 / 108), (8, 13 / 113), (15, 20 / 120)):   # measured ~0.14, ~0.20, ~0.21
        runs, hits = 300, 0
        for s in range(runs):
            real = _reals_with_import_cluster(size)
            made = fakes(real, [f"s{i}.x" for i in range(100)], f"cluster{s}".encode(), NOW)
            hits += _most_clustered(real + made, random.Random(s)) in real
        rate = hits / runs
        # Near blind, far from the 0.9+ a cluster would score if fakes never shared its day. The gap to
        # blind is the smoothing residual; 0.30 clears the measured rates by >3 standard errors, so the
        # bar catches a reproduction regression without turning flaky.
        assert rate <= 0.30, f"size {size}: cluster-sort finds a real {rate:.2f} (blind {blind:.2f})"
