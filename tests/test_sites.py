import re
from urllib.parse import urlencode

import pytest

from identity.signin import Login, SignIn
from identity.sites import Site

WORDS = ["invoice", "supplier", "audit", "shipment", "payroll", "budget", "contract", "warehouse"]
REAL, FAKE = Login("mail.lab", "ana", "right horse", "laptop-1"), Login("reports.lab", "ana", "never used", "laptop-1")


def lab():
    alerts = []
    signin = SignIn([REAL], [FAKE], alerts.append, lambda laptop: None)
    return Site("mail.lab", WORDS, b"s", signin), Site("reports.lab", WORDS, b"s", signin), alerts


def enter(site, user, password):
    form = urlencode({**dict.fromkeys(site.fields), site.fields[0]: user, site.fields[1]: password})
    return site.respond("POST", site.login_path, {}, form, "10.0.0.5")


def test_every_listed_page_is_served_with_its_title():
    site, _, _ = lab()
    status, headers, _ = enter(site, "ana", "right horse")
    cookie = {"cookie": headers["Set-Cookie"].split(";")[0]}
    assert status == 303 and len(site.pages) >= 6 and site.pages[0][0] == "/"
    assert len({p for p, _ in site.pages}) == len({t for _, t in site.pages}) == len(site.pages)
    for path, title in site.pages:
        status, _, body = site.respond("GET", path, cookie, "", "10.0.0.5")
        assert status == 200 and f"<title>{title}</title>" in body
    assert site.respond("GET", "/no-such-page", cookie, "", "x")[0] == 404


def test_nothing_is_shown_before_logging_in_not_even_which_pages_exist():
    site, _, _ = lab()
    for path in (site.pages[1][0], "/no-such-page"):
        status, headers, body = site.respond("GET", path, {}, "", "x")
        assert status == 303 and headers["Location"] == site.login_path and not body
    assert site.respond("GET", site.login_path, {}, "", "x")[0] == 200


def test_a_fake_login_is_refused_exactly_like_a_wrong_password_and_reported():
    real, fake, alerts = lab()
    wrong = enter(fake, "ana", "guess")                            # wrong pw on a fake name: refused, a visit
    assert [a["kind"] for a in alerts] == ["visit"] and alerts[0]["service"] == "reports.lab"
    assert enter(real, "ana", "right horse")[0] == 303             # one visit does not cut: the real user still gets in
    assert enter(fake, "ana", "never used") == wrong               # the fake's OWN password: same refusal
    assert alerts[-1]["kind"] == "login" and alerts[-1]["service"] == "reports.lab"  # ...but a login alarm
    assert enter(real, "ana", "right horse")[0] == wrong[0]        # the login cut the laptop off


def test_sites_differ_from_each_other_and_between_installs():
    a, b, _ = lab()
    other = Site("mail.lab", WORDS, b"other", None)
    assert a.pages != b.pages and a.pages != other.pages
    many = [Site(f"s{i}.lab", WORDS, b"s", None) for i in range(40)]
    assert len({s.fields for s in many}) > 3 and len({s.login_path for s in many}) > 3
    assert Site("mail.lab", WORDS, b"s", None).pages == a.pages


def test_page_names_come_only_from_the_companys_words():
    site, _, _ = lab()
    used = {w for path, _ in site.pages for w in re.findall(r"[a-z]+", path)}
    assert used <= set(WORDS)
    with pytest.raises(ValueError):
        Site("mail.lab", ["one", "two"], b"s", None)


def test_what_a_visitor_sends_is_never_echoed_as_markup():
    site, _, _ = lab()
    assert "<script>" not in enter(site, "<script>", "x")[2]


def test_every_address_in_the_history_is_a_page_the_site_serves():
    from datetime import datetime, timedelta, timezone

    from identity.records import Record
    from identity.traces import history
    now = datetime(2026, 12, 26, 20, tzinfo=timezone.utc)
    site, _, _ = lab()
    visits = history(Record("mail.lab", now - timedelta(days=60), now, 300), b"s", now,
                     site.pages, (site.login_path, site.name))
    assert len(visits) > 100
    # Every address is one the site serves: a listed page, or the login page a logged-out visit
    # redirects through (also served, though not in the page list).
    served = set(site.pages) | {(site.login_path, site.name)}
    assert {(v.url.removeprefix("https://mail.lab"), v.title) for v in visits} <= served
