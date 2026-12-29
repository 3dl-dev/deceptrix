"""The browser history a login leaves is rendered from its Record and the pages its site really
serves, so a real login and a fake one -- whose records are drawn from the same distribution -- have
matching records and point only at real served pages, written the way Edge writes them.

Two gates. The record-match gate renders both sides with our code, so on its own it proves only that
the records match. The structure gate compares the shape of our rows -- which transitions occur, what
each links from, which pages start a session, where a redirect sits -- with a real Edge history the
peer captured in the lab (tests/data/edge_history_sample.json). It deliberately does NOT compare how
many, how long or at what time: the capture script clicks at a fixed pace, so those are artefacts."""
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import identity.traces as traces
from identity.records import Record, fakes, person
from identity.sites import LOGIN_PATHS, Site
from identity.traces import RETENTION, Visit, _count, _utc, history

NOW = datetime(2026, 12, 26, 9, 0, 0, tzinfo=timezone.utc)
SAMPLE = Path(__file__).parent / "data" / "edge_history_sample.json"

# credential-shaped: a PEM/ssh header, an AWS-style id, or a long opaque token
_SECRET = re.compile(r"-----BEGIN |ssh-(rsa|ed25519)|AKIA[0-9A-Z]{16}|[A-Za-z0-9+/=_-]{40,}")

WORDS = ["invoice", "supplier", "audit", "shipment", "payroll", "budget", "contract", "warehouse",
         "ledger", "forecast", "claims", "expense"]
SITE = Site("mail.lab.example", WORDS, b"fix", None)       # supplies real pages + login path
PAGES, LOGIN = SITE.pages, (SITE.login_path, SITE.name)


def _rec(host="mail.lab.example", created=400, used_days=None, used_hours=3, times=1200):
    last = NOW - (timedelta(days=used_days) if used_days else timedelta(hours=used_hours))
    return Record(host, NOW - timedelta(days=created), last, times)


def _real():
    return [
        _rec("mail.lab.example", 400, times=1200),
        _rec("chat.lab.example", 300, used_days=1, times=800),
        _rec("tracker.lab.example", 500, used_days=9, times=140),
        _rec("vault.lab.example", 200, used_days=30, times=40),
        _rec("oldwiki.lab.example", 700, used_days=160, times=18),
    ]


def _path(url):
    rest = url.split("://", 1)[1]
    i = rest.find("/")
    return rest[i:] if i >= 0 else "/"


def _gap_us(a, b):      # microseconds from a to b, computed exactly from the timedelta
    td = b - a
    return td.days * 86400 * 10**6 + td.seconds * 10**6 + td.microseconds


def _kind(url, login_path):
    p = _path(url)
    return "root" if p == "/" else ("login" if p in LOGIN_PATHS or p == login_path else "deep")


def H(r, secret):
    return history(r, secret, NOW, PAGES, LOGIN)


def test_history_count_rises_with_recent_use_and_is_deterministic():
    light = _rec("a.lab.example", 60, used_days=1, times=10)
    heavy = _rec("b.lab.example", 60, used_days=1, times=400)
    assert len(H(heavy, b"s")) > len(H(light, b"s"))
    assert H(heavy, b"s") == H(heavy, b"s")                # deterministic
    assert H(heavy, b"s") != H(heavy, b"other")            # seed-dependent


def test_the_count_is_the_same_function_of_the_record_for_every_login():
    r = _rec("svc.lab.example", 50, used_days=2, times=90)
    assert H(r, b"i") == history(Record(*r.__dict__.values()), b"i", NOW, PAGES, LOGIN)


def test_an_old_login_has_no_history_and_we_do_not_fix_it():
    old = Record("svc.lab.example", NOW - timedelta(days=700), NOW - RETENTION - timedelta(days=5), 5000)
    assert H(old, b"s") == []


def test_visits_fall_inside_the_logins_life_and_the_retention_window():
    r = _real()[2]
    lo = max(r.created_at, NOW - RETENTION)
    for v in H(r, b"s"):
        assert lo <= v.visited_at <= r.last_used


def test_no_credential_cookie_or_token_is_ever_rendered():
    assert {f for f in Visit.__dataclass_fields__} == {
        "seq", "url", "title", "visited_at", "from_seq", "transition", "redirect", "duration"}
    for r in _real():
        for v in H(r, b"s"):
            assert v.url.startswith("https://") and "?" not in v.url and "@" not in v.url
            assert not _SECRET.search(v.url) and not _SECRET.search(v.title)


def test_the_newest_visit_is_exactly_at_last_used():
    for r in _real():
        h = H(r, b"s")
        if h:
            assert max(v.visited_at for v in h) == r.last_used


def test_visits_follow_one_persons_daily_rhythm_shared_across_their_logins():
    secret = b"person-1"
    recs = [_rec(f"s{i}.lab.example", 60, used_days=1, times=500) for i in range(4)]
    overnight = total = 0
    mean_hours = []
    for r in recs:
        hrs = [v.visited_at.hour for v in H(r, secret)]
        overnight += sum(1 for h in hrs if h < 6)
        total += len(hrs)
        mean_hours.append(sum(hrs) / len(hrs))
    assert overnight / total < 0.15
    assert max(mean_hours) - min(mean_hours) < 2.0


def test_a_service_that_is_not_a_full_address_is_refused():
    with pytest.raises(ValueError):
        H(_rec("tracker", 10, used_days=1, times=10), b"s")
    H(_rec("tracker.lab.example", 10, used_days=1, times=10), b"s")
    H(_rec("https://tracker.lab.example/", 10, used_days=1, times=10), b"s")


def test_a_pages_title_depends_only_on_the_page():
    seen = {}
    for v in H(_rec(times=800), b"s"):
        assert seen.setdefault(v.url, v.title) == v.title


def test_every_row_is_a_served_page_or_the_login_page_and_nothing_is_invented():
    assert not hasattr(traces, "_page_vocab")              # no path synthesis left in the renderer
    allowed = {f"https://mail.lab.example/{p.lstrip('/')}" for p, _ in PAGES}
    allowed.add(f"https://mail.lab.example/{SITE.login_path.lstrip('/')}")
    h = H(_rec(times=800), b"s")
    assert h and all(v.url in allowed for v in h)


def test_visits_carry_explicit_seq_and_from_seq_indices():
    h = H(_rec(times=800), b"s")
    assert [v.seq for v in h] == list(range(len(h)))
    by_seq = {v.seq: v for v in h}
    for v in h:
        assert v.from_seq is None or 0 <= v.from_seq < v.seq
        if v.from_seq is not None:
            assert by_seq[v.from_seq].visited_at <= v.visited_at


def test_a_logged_out_open_redirects_through_the_login_page_with_a_zero_duration_start():
    # Edge: typing a site while logged out makes "/" (typed, duration 0) -> login (typed, redirect)
    # -> "/" (form_submit). Every login-page row must be that redirect, with a 0-duration root start.
    seen_login = False
    for secret in (b"a", b"b", b"c"):
        h = H(_rec(times=1500), secret)
        by_seq = {v.seq: v for v in h}
        for v in h:
            assert v.transition in ("typed", "link", "bookmark", "form_submit")
            assert isinstance(v.duration, int) and v.duration >= 0
            if _kind(v.url, SITE.login_path) == "login":
                seen_login = True
                assert v.redirect and v.transition == "typed"
                start = by_seq[v.from_seq]
                assert _kind(start.url, SITE.login_path) == "root"
                assert start.transition == "typed" and start.duration == 0
            else:
                assert not v.redirect
    assert seen_login                                      # the redirect structure was exercised


def test_a_visits_duration_is_the_time_until_the_page_it_leads_to():
    # Edge records a page's dwell as the time until the next visit it leads to; a redirect is
    # instant (the login page shares the "/" visit time, and that "/" has duration 0); only a
    # session's last page has a free duration. So we draw the dwell first and place the next visit
    # from it. Edge notes the end 2.4-4.3 ms after the next visit began; an exact match would be a tell.
    h = H(_rec(times=1500), b"dur")
    assert h
    by = {v.seq: v for v in h}
    nxt = {v.from_seq: v for v in h if v.from_seq is not None}   # linear chain: one next each
    saw_redirect = False
    for v in h:
        lead = nxt.get(v.seq)
        if lead is not None and not lead.redirect:
            assert 2_000 <= v.duration - _gap_us(v.visited_at, lead.visited_at) <= 5_000
        if v.redirect:                             # login page arrives when "/" redirected to it
            saw_redirect = True
            src = by[v.from_seq]
            assert v.visited_at == src.visited_at and src.duration == 0
    assert saw_redirect
    # the Edge sample obeys the same relation (its dwell is the gap, up to ~5 ms longer)
    d = json.loads(SAMPLE.read_text())
    child = {}
    for v in d["visits"]:
        if v.get("from_visit"):
            child.setdefault(v["from_visit"], v)
    for v in d["visits"]:
        c = child.get(v["id"])
        if c:
            gap = c["visit_time"] - v["visit_time"]
            assert 0 <= gap and v["visit_duration"] - gap <= 5000


# ---- structure gate: our rows must have the same shape as a real Edge history ----

def _structure(visits, login_path):
    by = {v.seq: v for v in visits}
    trans, entries, links, redir = set(), set(), set(), set()
    for v in visits:
        trans.add(v.transition)
        frm = "START" if v.from_seq is None else by[v.from_seq].transition
        links.add((v.transition, frm))
        if v.from_seq is None:
            entries.add((v.transition, _kind(v.url, login_path)))
        if v.redirect:
            redir.add((v.transition, _kind(v.url, login_path)))
    return trans, entries, links, redir


def _sample_structure():
    d = json.loads(SAMPLE.read_text())
    urls = {u["id"]: u["url"] for u in d["urls"]}
    byid = {v["id"]: v for v in d["visits"]}
    core = {0: "link", 1: "typed", 2: "bookmark", 7: "form_submit", 8: "reload"}
    trans, entries, links, redir = set(), set(), set(), set()
    for v in d["visits"]:
        c = core[v["transition"] & 0xFF]
        trans.add(c)
        f = v.get("from_visit")
        frm = "START" if f in (0, None) else core[byid[f]["transition"] & 0xFF]
        links.add((c, frm))
        if f in (0, None):
            entries.add((c, _kind(urls[v["url"]], "")))
        if v["transition"] & 0x80000000:                   # server redirect
            redir.add((c, _kind(urls[v["url"]], "")))
    return trans, entries, links, redir


def test_rendered_history_matches_a_real_edge_history_structure():
    # Aggregate the shape over several sites and installs, then require it equal the real Edge
    # history's shape -- no transition, link, entry or redirect we invent that Edge never does, and
    # none of Edge's that we fail to produce. Counts, durations and hours are NOT compared.
    sites = [Site(h, WORDS, b"s", None) for h in
             ("mail.lab", "books.lab", "expenses.lab", "files.lab", "people.lab")]
    trans, entries, links, redir = set(), set(), set(), set()
    for secret in (b"i1", b"i2", b"i3"):
        for s in sites:
            r = Record(s.host, NOW - timedelta(days=200), NOW - timedelta(days=1), 900)
            vs = history(r, secret, NOW, s.pages, (s.login_path, s.name))
            t, e, l, rd = _structure(vs, s.login_path)
            trans |= t; entries |= e; links |= l; redir |= rd
    st, se, sl, sr = _sample_structure()
    assert trans == st, f"transitions {trans} vs edge {st}"
    assert entries == se, f"entries {entries} vs edge {se}"
    assert links == sl, f"links_from {links} vs edge {sl}"
    assert redir == sr, f"redirects {redir} vs edge {sr}"


# ---- the record-match gate: necessary, not sufficient ----

def _end_hits(reals, fakes_, key):
    allr = reals + fakes_
    real_ids = {id(r) for r in reals}
    vals = {id(r): key(r) for r in allr}

    def share(target):
        grp = [r for r in allr if vals[id(r)] == target]
        return sum(1 for r in grp if id(r) in real_ids) / len(grp)

    return share(max(vals.values())), share(min(vals.values()))


def _best_sort(real_of, trials=300):
    """How often the best simple sort puts a real login first, over many installs. Attacker needs only
    the row COUNT, so we call _count rather than render. Both sort ends, ties scored by real share."""
    services = [f"svc{i}.lab.example" for i in range(100)]
    now = _utc(NOW)

    def count(r):
        return _count(_utc(r.created_at), _utc(r.last_used), now, r.times_used)[0]

    def recency(r):
        return -(NOW - r.last_used).total_seconds()

    hits = {f"{n}-{e}": 0 for n in ("count", "recency", "combined") for e in ("hi", "lo")}
    for t in range(trials):
        real = real_of(t)
        fake = fakes(real, services, f"install-{t}".encode(), NOW)
        allr = real + fake
        cnts = {id(r): count(r) for r in allr}
        recs = {id(r): recency(r) for r in allr}

        def z(d):
            vals = list(d.values())
            m = sum(vals) / len(vals)
            sd = (sum((x - m) ** 2 for x in vals) / len(vals)) ** 0.5 or 1.0
            return {k: (v - m) / sd for k, v in d.items()}

        zc, zr = z(cnts), z(recs)
        for name, key in (("count", lambda r: cnts[id(r)]),
                          ("recency", lambda r: recs[id(r)]),
                          ("combined", lambda r: zc[id(r)] + zr[id(r)])):
            hi, lo = _end_hits(real, fake, key)
            hits[f"{name}-hi"] += hi
            hits[f"{name}-lo"] += lo
    return {k: v / trials for k, v in hits.items()}


def test_records_match_so_no_sort_finds_a_real_login_much_above_blind():
    # Proves only that real and fake RECORDS match (it scores both with our code), not that our rows
    # look like a browser's -- that is the structure gate above. The founder agreed on 2026-12-27 to judge
    # the average over many people, at the same limit; one unusual person is reported, not judged.
    blind = 5 / 105
    rates = _best_sort(lambda t: person([f"real{i}.lab.example" for i in range(5)], b"who%d" % t, NOW))
    best = max(rates.values())
    odd = max(_best_sort(lambda t: _real()).values())
    print(f"\nblind={blind:.3f}  many people: best={best:.3f}  one unusual person: best={odd:.3f}")
    assert best <= 2 * blind, f"an attacker finds a real login first {best:.3f} of the time (blind {blind:.3f})"
