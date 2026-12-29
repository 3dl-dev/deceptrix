"""One login record, projected into every store so they cannot disagree (package 1.6).

Browser passwords (`passwords.py`) and browser history (`edge.py`) already come from one `Saved`. This
adds the two remaining stores -- a Windows Credential Manager entry and a fake Windows-domain account --
reading the SAME canonical fields, so an attacker who compares stores sees one consistent person.

The canonical usage is the history-derived login count and last login (`passwords._uses`), not the raw
`record.times_used`: many visits need no login, so this is what the browser actually shows, and every
other store agrees with the history by using it too.
"""
import re
from datetime import timedelta

from .passwords import _uses
from .signin import fake_session_token

# samAccountName may not contain any of these, and is capped at 20 characters.
_SAM_FORBIDDEN = re.compile(r'[\\/:*?"<>|,+=\[\];@\s]')

SESSION_LIFETIME = timedelta(days=14)   # how long a signed-in session cookie lives from last use


def canonical(saved):
    """The one source every store reads: name, password, creation, and observed usage."""
    uses, last = _uses(saved)
    return {"service": saved.site.host, "user": saved.user, "password": saved.password,
            "created_at": saved.record.created_at,
            "last_used": last if uses else None, "times_used": uses}


def _sam(user):
    return _SAM_FORBIDDEN.sub("", user)[:20]


def domain_account(saved, domain):
    """A fake Active Directory account the controller watches: a logon attempt on it (DC event 4624/4768)
    is a touch, matched by samAccountName. 2.6 provisions a real account from these attributes, so an
    attempt can be logged. Dates and count come from the one record."""
    c = canonical(saved)
    sam = _sam(c["user"])
    return {"sam": sam, "upn": f"{sam}@{domain}",
            "when_created": c["created_at"], "pwd_last_set": c["created_at"],
            "last_logon": c["last_used"], "logon_count": c["times_used"],
            "member_of": ["Domain Users"], "enabled": True}


def session_cookie(saved, secret):
    """A live signed-in session cookie for the same login -- the fourth store. Present ONLY when the
    history shows the login was used: you cannot carry a live session for a login you never signed into,
    so the cookie store agrees with the browser history. Its name is the site's own (seeded per install,
    never a fixed default), and its value is a token the sign-in service recognises -- presenting it
    (riding the session) alarms and cuts the laptop, like using a fake login. Dates come from the one
    record. Returns None when there is no live session to plant."""
    c = canonical(saved)
    if not c["times_used"]:
        return None
    host = c["service"]
    return {"host": host, "name": saved.site.cookie, "service": host, "user": c["user"],
            "value": fake_session_token(secret, host, c["user"]),
            "created": c["last_used"], "last_access": c["last_used"],
            "expires": c["last_used"] + SESSION_LIFETIME,
            "secure": True, "http_only": True, "same_site": "Lax"}


def credential_manager_entry(saved):
    """A generic Windows Credential Manager entry for the same login -- the second store, so people who
    save nothing in the browser still carry fakes. Written with DPAPI at plant time; here is its shape."""
    c = canonical(saved)
    return {"target": c["service"], "username": c["user"], "type": "GENERIC",
            "persist": "LOCAL_MACHINE", "last_written": c["last_used"] or c["created_at"]}
