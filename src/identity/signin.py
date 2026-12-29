"""The lab's stand-in for a company's sign-in service. A login planted on a laptop has one use:
whoever presents it has read that laptop, so the laptop and every login kept on it are cut off."""
import base64
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from math import comb


def fake_session_token(secret: bytes, service: str, user: str) -> str:
    """The value planted in a fake session cookie, and the one the service recognises as one of ours.
    Derived from the per-install secret, so it is unguessable and unique per login and per install; the
    same shape as a real token (secrets.token_urlsafe(32): 43 url-safe chars), so no attacker can sort
    cookies by token format."""
    mac = hmac.new(secret, f"{service}\0{user}".encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()


@dataclass(frozen=True)
class Login:
    service: str        # the site's address: people use one name on many sites
    user: str
    password: str
    laptop: str         # the machine it is saved on


class SignIn:
    def __init__(self, real, fake, alert, isolate, delay=0.0, clock=time.monotonic, escalate=3, cut_log=None,
                 secret=b""):
        """isolate: cuts a laptop off the network. delay: seconds from a fake login to the cut.
        escalate: wrong-password visits to a laptop's fake names that warn before one cuts (typo tolerance).
        cut_log: optional sink for cutoff events {at, target: {laptop}|{user}, action} (CONTRACTS §5).
        secret: the per-install seed; given it, planted fake session cookies are recognised too (riding one
        is a touch). Off by default (no secret -> no cookie detection)."""
        self.real, self.fake = {(x.service, x.user): x for x in real}, {(x.service, x.user): x for x in fake}
        if self.real.keys() & self.fake.keys():
            raise ValueError("a fake login is also a real one")
        self.alert, self.isolate, self.delay, self.clock = alert, isolate, delay, clock
        self.escalate, self.cut_log = escalate, cut_log
        self.sessions = {}          # token -> Login
        self.due = {}               # laptop -> {"at": when, "users": set of users to cut with it}
        self.cut, self.cut_users = set(), set()
        self.visits = {}            # laptop -> count of wrong-password attempts on its fake names
        # token -> the fake Login it belongs to, so riding a planted fake session cookie is a touch.
        self.fake_cookies = ({fake_session_token(secret, x.service, x.user): x for x in fake}
                             if secret else {})

    def _log_cut(self, target):
        if self.cut_log:
            self.cut_log({"at": datetime.now(timezone.utc).isoformat(), "target": target, "action": "cut"})

    def _schedule(self, laptop, user):
        """A fake was used on `laptop` by `user`: schedule the cut (CONTRACTS §4 — the laptop AND the
        user's sessions, so a thief off the laptop is stopped too)."""
        if laptop in self.cut:
            return
        due = self.due.setdefault(laptop, {"at": self.clock() + self.delay, "users": set()})
        due["users"].add(user)

    def settle(self):
        """Make the cuts that are due. Call it on a timer: an intruder may never try again."""
        for laptop, due in list(self.due.items()):
            if self.clock() >= due["at"]:
                del self.due[laptop]
                self.cut.add(laptop)
                self.isolate(laptop)
                self._log_cut({"laptop": laptop})
                for user in due["users"]:           # end the user's sessions everywhere, not just this laptop
                    self.cut_users.add(user)
                    for tok in [t for t, lg in self.sessions.items() if lg.user == user]:
                        del self.sessions[tok]
                    self._log_cut({"user": user})

    def _touch(self, kind, service, user, source, laptop):
        self.alert({"at": datetime.now(timezone.utc).isoformat(), "source": source,
                    "laptop": laptop, "service": service, "user": user, "kind": kind})

    def sign_in(self, service, user, password, source) -> str | None:
        """A session token, or None: the same refusal whatever the reason.

        A fake username is scored before the password is even weighed: the right password is the fake's
        own login (alarm, cut); any other password is a visit (warn only, no user). A real username with a
        wrong password, or an unknown username, is nobody's decoy and is not a touch."""
        self.settle()
        who = service, user
        if who in self.fake:
            fake = self.fake[who]
            # A fake username is itself a decoy, so any attempt on it is a signal (CONTRACTS 3-4, founder
            # 2026-12-28). Its own planted password is a `login`: whoever has it read the laptop -> immediate
            # alarm and cut. Any other password is a `visit` (Warn): people fat-finger, so one does not cut,
            # but repeated wrong-password visits for a laptop escalate to a cut at `escalate`.
            if hmac.compare_digest(fake.password.encode(), password.encode()):
                self._touch("login", service, user, source, fake.laptop)
                self._schedule(fake.laptop, user)
                self.settle()
            else:
                self._touch("visit", service, None, source, fake.laptop)
                self.visits[fake.laptop] = self.visits.get(fake.laptop, 0) + 1
                if self.visits[fake.laptop] >= self.escalate:
                    self._schedule(fake.laptop, user)
                    self.settle()
            return None
        login = self.real.get(who)
        if login is None or not hmac.compare_digest(login.password.encode(), password.encode()):
            return None
        if login.laptop in self.cut or login.user in self.cut_users:
            return None
        token = secrets.token_urlsafe(32)
        self.sessions[token] = login
        return token

    def enforce_cut(self, target):
        """Re-assert a cut decided earlier (e.g. replayed from the controller's journal after a restart),
        without a fresh alarm or schedule: mark the laptop or user cut so it is refused again at once."""
        (kind, who), = target.items()
        if kind == "laptop":
            self.cut.add(who)
        elif kind == "user":
            self.cut_users.add(who)

    def valid(self, service, token, source=None) -> str | None:
        """Whose session this is, if it still stands. A presented fake session cookie is a touch: whoever
        rides it has read the laptop, so it alarms and the laptop AND the user are cut, like a fake login
        (the user is named so a copy-elsewhere cut ends their sessions too). source: where the request came
        from, for the touch."""
        self.settle()
        login = self.sessions.get(token)
        stands = (login and login.service == service
                  and login.laptop not in self.cut and login.user not in self.cut_users)
        if stands:
            return login.user
        ride = self.fake_cookies.get(token)
        if ride and ride.service == service:
            self._touch("fake-session", service, ride.user, source, ride.laptop)
            self._schedule(ride.laptop, ride.user)
            self.settle()
        return None


def breach_odds(fakes: int, real: int, tries: int) -> float:
    """Chance that an attacker who cannot tell them apart uses a real login within the first
    `tries`, the number that fit in before the cut takes effect."""
    tries = min(tries, fakes + real)
    ways = comb(fakes + real, tries)
    return (ways - comb(fakes, tries)) / ways
