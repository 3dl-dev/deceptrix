"""Render the browser history a saved login leaves behind, from its Record and the pages its site
really serves.

A real login and a fake one are told apart only if their traces differ, so history is a pure
function of the record (and the site's pages): the renderer never sees a real/fake flag, and the row
count follows the record's recent use by one rule for every login. Fakes, drawn from the spread of
the person's own real logins (see records.fakes), leave the same kind of footprint.

Rows must also read like rows a real browser wrote, matched against a captured Edge history
(tests/data/edge_history_sample.json). So a session is one of the three shapes Edge records:
  - logged out: "/" typed (the redirect's first visit, duration 0) -> the login page, typed and
    marked redirect -> "/" by form_submit, then link clicks;
  - logged in: "/" typed, then link clicks;
  - bookmark: a deep page by bookmark, then link clicks.
Every row points at a page the site serves (or the login page), with that page's own title; the
renderer invents no path or title. The newest visit is the login's last use, visits follow one
person's daily rhythm shared across their logins, and the service must be a full address we run.
Each visit carries an explicit seq, the from_seq it was reached from, its transition, a redirect
flag and a duration -- the shape the SQLite side needs. Counts, durations and hours are the capture
script's artefacts and are not fitted to it.

We do not invent recent history for an idle login (browsers prune old visits), and we render no
cookie, token or password: a credential nothing watches is worse than none, so those wait for the
sign-in service. This is history only.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from world.seed import stream

RETENTION = timedelta(days=90)      # browsers keep roughly a quarter of history; older rows are gone
MAX_ROWS = 5000                     # a sane ceiling so one record can't blow up the trace
UTC = timezone.utc


@dataclass(frozen=True)
class Visit:
    seq: int                    # this visit's index, 0..n-1 in chronological order
    url: str
    title: str
    visited_at: datetime        # timezone-aware UTC
    from_seq: int | None        # the seq this visit was reached from in its session, else None
    transition: str             # 'typed' | 'bookmark' | 'link' | 'form_submit'
    redirect: bool              # True if this visit arrived by a server redirect (the login page)
    duration: int               # dwell, microseconds; 0 for a redirect's first visit


def _utc(dt):
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _host(service):
    """The hostname of a service we run. A bare name (no dot) is refused: it must be a full address
    so we never turn it into a real outside site."""
    host = service.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0].strip().strip(".")
    if "." not in host:
        raise ValueError(f"service must be a full address of a system we run, got {service!r}")
    return host.lower()


def _diurnal(secret):
    """One person's hour-of-day weights, derived from the install secret and shared by all their
    logins: near-silent overnight, active through a waking day with a peak band."""
    rng = stream(secret, "person", 0)
    wake, sleep = rng.randint(6, 9), rng.randint(22, 24)
    peak = rng.randint(wake + 1, sleep - 2)
    w = []
    for h in range(24):
        if h < wake or h >= sleep:
            w.append(0.03)
        else:
            w.append(1.0 + (1.2 if abs(h - peak) <= 1 else 0.0))
    return w


def _hour(w, rng):
    r = rng.random() * sum(w)
    c = 0.0
    for h, x in enumerate(w):
        c += x
        if r <= c:
            return h
    return 23


def _count(created, last, now, times_used):
    """How many visits survive in the retention window -- the recent slice of the login's use. The
    same function for real and fake, so it can never separate them."""
    span = max((last - created).total_seconds(), 1.0)
    lo = max(created, now - RETENTION)
    visible = (last - lo).total_seconds()
    if visible <= 0:                                    # last used before the window: nothing kept
        return 0, lo
    rate = times_used / span                            # visits per second across the login's life
    return max(0, min(round(rate * visible), times_used, MAX_ROWS)), lo


def _partition(n, s, rng):
    parts = [1] * s
    for _ in range(n - s):
        parts[rng.randrange(s)] += 1
    return parts


def _dwell(rng):
    return int(rng.uniform(2.0, 180.0) * 1_000_000)     # a human dwell; not fitted to the capture


def _session_nodes(count, rng, landing, login, deep, pages):
    """The linear chain of (path, title, prev_index, transition, redirect) for one session, in one
    of the three shapes Edge records: logged out (a redirect through the login page), logged in, or
    a bookmark onto a deep page -- each followed by link clicks."""
    login_path, login_title = login
    pick = rng.random()
    if count >= 3 and pick < 0.45:                      # logged out: "/" -> login (redirect) -> "/"
        nodes = [(landing[0], landing[1], None, "typed", False),
                 (login_path, login_title, 0, "typed", True),
                 (landing[0], landing[1], 1, "form_submit", False)]
    elif pick < 0.70:                                   # bookmark: entry on a deep page
        path, title = deep[rng.randrange(len(deep))]
        nodes = [(path, title, None, "bookmark", False)]
    else:                                               # logged in: land on "/"
        nodes = [(landing[0], landing[1], None, "typed", False)]
    while len(nodes) < count:                           # link clicks onward, each from the last
        path, title = pages[rng.randrange(len(pages))]
        nodes.append((path, title, len(nodes) - 1, "link", False))
    return nodes


def history(record, secret, now, pages, login) -> list[Visit]:
    """The browser-history rows for one login, deterministic in the install secret.

    pages: the (path, title) the site serves, pages[0] its landing page ("/").
    login: (login_path, title) of the site's login page."""
    host = _host(record.service)
    if not pages:
        raise ValueError("pages must list at least the site's landing page")
    login_path, login_title = login
    created, last, now = _utc(record.created_at), _utc(record.last_used), _utc(now)
    n, lo = _count(created, last, now, record.times_used)
    if n == 0:
        return []
    w = _diurnal(secret)                                # the person's rhythm, shared across logins
    rng = stream(secret, f"history:{host}", 0)
    landing = pages[0]
    deep = [p for p in pages if p[0] not in ("/", "")] or [landing]
    sessions = max(1, min(n, round(n / rng.uniform(3, 9))))
    span_days = max((last.date() - lo.date()).days, 0)

    rows = []                                           # [at, path, title, prev, transition, redirect, dur_us]
    counts = _partition(n, sessions, rng)
    avail_us = max(int((last - lo).total_seconds() * 1_000_000), 1)
    for s_i, count in enumerate(counts):
        nodes = _session_nodes(count, rng, landing, (login_path, login_title), deep, pages)
        # A page's dwell is the time until the visit it leads to, so draw each dwell and place the
        # next visit that far on -- duration then follows the gap. The edge into the login
        # page is a server redirect, so it is instant (its "/" start keeps duration 0). Only the
        # session's last page has a free dwell. Counts, durations and hours are not fitted to the
        # capture; only these relations are.
        dur = [0 if nodes[i + 1][4] else _dwell(rng) for i in range(count - 1)] + [_dwell(rng)]
        total = sum(dur[:count - 1])
        if total > avail_us:                            # a session cannot outlast the window
            f = avail_us / total
            dur = [int(dur[i] * f) for i in range(count - 1)] + [dur[-1]]
            total = sum(dur[:count - 1])
        if s_i == len(counts) - 1:                      # the last session ends exactly at last_used
            times = [last]
            for i in range(count - 2, -1, -1):
                times.insert(0, times[0] - timedelta(microseconds=dur[i]))
        else:
            day = lo.date() + timedelta(days=rng.randint(0, span_days))
            start = datetime(day.year, day.month, day.day, _hour(w, rng),
                             rng.randint(0, 59), rng.randint(0, 59), rng.randrange(1_000_000), tzinfo=UTC)
            start = min(max(start, lo), last - timedelta(microseconds=total))
            times = [start]
            for i in range(count - 1):
                times.append(times[-1] + timedelta(microseconds=dur[i]))
        # Edge notes a page's end a few milliseconds after the next visit has begun.
        dur = [d + rng.randrange(2_400, 4_300) if i < count - 1 and d else d for i, d in enumerate(dur)]
        srows = []
        for j, (path, title, prev_j, transition, redirect) in enumerate(nodes):
            row = [times[j], path, title, srows[prev_j] if prev_j is not None else None,
                   transition, redirect, dur[j]]
            srows.append(row)
            rows.append(row)

    rows.sort(key=lambda r: r[0])
    index = {id(r): i for i, r in enumerate(rows)}
    return [Visit(i, f"https://{host}/{path.lstrip('/')}", title, at,
                  index[id(prev)] if prev is not None else None, transition, redirect, dur)
            for i, (at, path, title, prev, transition, redirect, dur) in enumerate(rows)]


def trace(records, secret, now, pages, login) -> dict:
    """Every login's history, keyed by service -- the whole browser-history trace for a laptop.
    pages and login map a service to its page list and its (login_path, title)."""
    return {r.service: history(r, secret, now, pages[r.service], login[r.service]) for r in records}
