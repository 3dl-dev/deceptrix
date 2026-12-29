import math
import random
from datetime import datetime, timedelta, timezone

import pytest

from identity.records import Record, fakes

NOW = datetime(2026, 12, 26, 20, tzinfo=timezone.utc)


def real_logins(seed, n=5):
    """A person's logins, made without any code from the generator under test."""
    rng, out = random.Random(seed), []
    for i in range(n):
        last = NOW - timedelta(hours=min(rng.paretovariate(0.7), 3000))
        out.append(Record(f"real{i}.example", last - timedelta(days=rng.uniform(20, 900)), last,
                          int(3 * rng.paretovariate(0.8)) + 1))
    return out


def names(n):
    return [f"site{i}.example" for i in range(n)]


def test_every_record_could_have_happened():
    made = fakes(real_logins(1), names(200), b"s", NOW)
    assert len(made) == 200 and len({r.service for r in made}) == 200
    # Each is well-formed: either used (first use before last), or never used (saved, times 0, no later use).
    assert all(r.created_at <= r.last_used <= NOW for r in made)
    assert all(r.times_used >= 1 or (r.times_used == 0 and r.last_used == r.created_at) for r in made)


def test_the_secret_decides_and_order_says_nothing():
    real = real_logins(1)
    assert fakes(real, names(50), b"s", NOW) == fakes(real[::-1], names(50), b"s", NOW)
    assert fakes(real, names(50), b"s", NOW) != fakes(real, names(50), b"t", NOW)


def test_use_stays_within_what_one_person_could_do():
    # Fewer fakes, not weaker ones: weak ones would leave the real logins on top.
    real = real_logins(2)
    limit = sum(r.times_used for r in real) + 1000
    made = fakes(real, names(1000), b"s", NOW, most_uses=limit)
    assert 0 < len(made) < 1000 and sum(r.times_used for r in [*real, *made]) <= limit


def test_no_real_login_is_an_error():
    with pytest.raises(ValueError):
        fakes([], names(5), b"s", NOW)


def middle(records):
    """For an attacker who has read our code and looks for what the fakes were drawn around."""
    def point(r):
        return [math.log(r.times_used + 1), math.log((NOW - r.last_used).total_seconds() + 1),
                math.log((r.last_used - r.created_at).total_seconds() + 1)]
    points = [point(r) for r in records]
    mean = [sum(c) / len(points) for c in zip(*points)]
    return lambda r: sum((a - b) ** 2 for a, b in zip(point(r), mean))


SORTS = {"most used": lambda all: lambda r: -r.times_used, "least used": lambda all: lambda r: r.times_used,
         "latest": lambda all: lambda r: -r.last_used.timestamp(), "stalest": lambda all: lambda r: r.last_used,
         "oldest": lambda all: lambda r: r.created_at, "newest": lambda all: lambda r: -r.created_at.timestamp(),
         "middle": middle}


def first_is_real(sort, runs=400, n=100):
    """How often an attacker who sorts the logins this way begins with a real one."""
    hits = 0
    for seed in range(runs):
        real = real_logins(seed)
        everything = real + fakes(real, names(n), str(seed).encode(), NOW)
        hits += min(everything, key=SORTS[sort](everything)) in real
    return hits / runs


@pytest.mark.parametrize("sort", SORTS)
def test_sorting_by_use_or_date_barely_beats_picking_blindly(sort):
    assert first_is_real(sort) <= 0.12          # blind is 5 in 105, 0.048
