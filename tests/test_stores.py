"""1.6 -- one login record feeds every store, so browser passwords, Windows Credential Manager and a
fake Windows-domain account never disagree on the name, the dates or the count. The observed usage each
store shows is the history-derived login count (not the raw record), so every store also agrees with the
browser history."""
from datetime import datetime, timedelta, timezone

from identity.passwords import Saved, _uses
from identity.records import Record
from identity.signin import fake_session_token
from identity.sites import Site
from identity.stores import canonical, credential_manager_entry, domain_account, session_cookie
from identity.traces import Visit
from identity.laptop import plan

UTC = timezone.utc
NOW = datetime(2026, 12, 28, 20, tzinfo=UTC)
WORDS = ["invoice", "supplier", "audit", "shipment", "payroll", "budget", "contract", "ledger"]


def _saved(user, visits, created=NOW - timedelta(days=200), times=12):
    rec = Record("payroll.corp.internal", created, NOW - timedelta(days=3), times)
    return Saved(Site("payroll.corp.internal", WORDS, b"s", None), user, "Pw0rd-abcdef", rec, visits)


def test_every_store_reads_the_same_name_dates_and_counts():
    p = plan(5, 5, "corp.internal", "ana.keller", "LT-1", WORDS, b"stores-16", NOW)
    saved = p.saved[0]
    c = canonical(saved)
    cred = credential_manager_entry(saved)
    acct = domain_account(saved, "corp.internal")

    assert cred["username"] == c["user"]                       # names
    assert acct["upn"] == f"{acct['sam']}@corp.internal"
    assert acct["sam"] and acct["sam"] in c["user"].replace(".", "") or acct["sam"] in c["user"]

    assert acct["when_created"] == c["created_at"] == saved.record.created_at   # dates
    assert acct["pwd_last_set"] == c["created_at"]
    assert acct["last_logon"] == c["last_used"]
    assert cred["last_written"] == (c["last_used"] or c["created_at"])

    assert acct["logon_count"] == c["times_used"]              # counts


def test_canonical_usage_comes_from_the_history_not_the_raw_record():
    p = plan(5, 5, "corp.internal", "ana.keller", "LT-1", WORDS, b"stores-16", NOW)
    saved = p.saved[0]
    uses, last = _uses(saved)
    c = canonical(saved)
    assert c["times_used"] == uses
    assert c["last_used"] == (last if uses else None)


def test_a_never_used_login_shows_as_never_used_everywhere():
    saved = _saved("ana.keller", visits=[])          # no form_submit visits -> never logged in
    c = canonical(saved)
    cred = credential_manager_entry(saved)
    acct = domain_account(saved, "corp.internal")
    assert c["times_used"] == 0 and c["last_used"] is None
    assert acct["logon_count"] == 0 and acct["last_logon"] is None
    assert cred["last_written"] == c["created_at"]   # falls back to creation, not "now"


def test_sam_account_name_is_valid_and_within_twenty_chars():
    saved = _saved('a.very.long.name=with:bad\\chars;and,more', visits=[])
    acct = domain_account(saved, "corp.internal")
    assert len(acct["sam"]) <= 20
    assert not (set(acct["sam"]) & set('"[]:;|=+*?<>/\\,'))      # AD-forbidden characters gone
    assert acct["upn"] == f"{acct['sam']}@corp.internal"


def _used_saved(user="ana.keller"):
    """A login the browser history shows was used: two form_submit visits."""
    visits = [Visit(0, "https://payroll.corp.internal/login", "Login", NOW - timedelta(days=20),
                    None, "form_submit", False, 0),
              Visit(1, "https://payroll.corp.internal/login", "Login", NOW - timedelta(days=4),
                    None, "form_submit", False, 0)]
    return _saved(user, visits)


def test_a_session_cookie_is_the_same_record_projected_as_a_live_session():
    saved = _used_saved()
    c = canonical(saved)
    ck = session_cookie(saved, b"cookie-secret")
    assert ck is not None and c["times_used"]
    assert ck["name"] == saved.site.cookie                     # the site's own seeded cookie name
    assert ck["host"] == c["service"] and ck["user"] == c["user"]
    assert ck["value"] == fake_session_token(b"cookie-secret", c["service"], c["user"])
    assert ck["created"] == c["last_used"] and ck["last_access"] == c["last_used"]  # dates from the record
    assert ck["expires"] > c["last_used"]                      # a live session has not expired
    assert ck["secure"] and ck["http_only"]


def test_a_never_used_login_carries_no_live_session_cookie():
    # You cannot hold a live session for a login you never signed into; the cookie store agrees with history.
    saved = _saved("ana.keller", visits=[])
    assert session_cookie(saved, b"cookie-secret") is None
