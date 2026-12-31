"""The lab's stand-in for a company's sign-in service. A login planted on a laptop has one use:
whoever presents it has read that laptop, so the laptop and every login kept on it are cut off."""
import base64
import hashlib
import hmac
import re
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


def password_hash(password: str) -> str:
    """A salted, slow hash of a fake login's password (CONTRACTS §2). scrypt (RFC 7914), N=16384 r=8 p=1,
    dklen=32, a fresh 16-byte random salt; encoded `scrypt$16384$8$1$<salt_b64>$<dk_b64>` (standard base64).
    Interoperable with the Go agent's golang.org/x/crypto/scrypt, so the controller verifies the agent's own
    hash. The controller stores this, never a usable password: a fake password is minted at the laptop,
    hashed here-shape, and the plaintext is discarded after planting."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$%s$%s" % (base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


# The one form accepted: the agreed costs, a 16-byte salt and a 32-byte key. Whoever enrols a hash writes its
# numbers, so other costs would let them choose how long every sign-in takes.
HASH = re.compile(r"scrypt\$16384\$8\$1\$([A-Za-z0-9+/]{22}==)\$([A-Za-z0-9+/]{43}=)")


def verify_password(password: str, encoded: str) -> bool:
    """True if `password` matches the scrypt hash `encoded` (CONTRACTS §2 verify). Constant-time compare.
    Returns False -- never raises -- on a malformed or non-scrypt string, so a corrupt stored record can
    never crash login detection."""
    form = HASH.fullmatch(encoded)
    if not form:
        return False
    salt, dk = map(base64.b64decode, form.groups())
    got = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
    return hmac.compare_digest(got, dk)


def _password_matches(fake, password: str) -> bool:
    """Does `password` match the fake login's own password? A product fake carries only a scrypt hash
    (enrolled hash-only, no usable password at the site), so verify against that; a simulation fake carries
    plaintext, so compare it in constant time. Either way the check is constant-time and never echoes the
    password. A cookie fake has neither, so no password is its own, an empty one included."""
    if fake.password_hash:
        return verify_password(password, fake.password_hash)
    return bool(fake.password) and hmac.compare_digest(fake.password.encode(), password.encode())


@dataclass(frozen=True)
class Login:
    service: str        # the site's address: people use one name on many sites
    user: str
    password: str       # the plaintext (simulation); "" for a fake the product enrolled hash-only
    laptop: str         # the machine it is saved on
    password_hash: str | None = None    # product: the site verifies against this scrypt hash, not plaintext


class SignIn:
    def __init__(self, real, fake, alert, isolate, delay=0.0, clock=time.monotonic, escalate=3, cut_log=None,
                 secret=b"", block=lambda source: None, laptop_at=lambda source: None):
        """isolate: cuts a laptop off the network. delay: seconds from a fake login to the cut.
        escalate: wrong passwords on fake names, from one source, at which that source is cut (typo tolerance).
        block: cuts an address off. laptop_at: which of our laptops is at an address, or None.
        cut_log: optional sink for cutoff events {at, target: {laptop}|{user}|{source}, action} (CONTRACTS §5).
        secret: the per-install seed; given it, planted fake session cookies are recognised too (riding one
        is a touch). Off by default (no secret -> no cookie detection)."""
        self.real, self.fake = {(x.service, x.user): x for x in real}, {}
        for x in fake:              # one login may sit in several stores, each with a password of its own
            self.fake.setdefault((x.service, x.user), []).append(x)
        if self.real.keys() & self.fake.keys():
            raise ValueError("a fake login is also a real one")
        self.alert, self.isolate, self.delay, self.clock = alert, isolate, delay, clock
        self.escalate, self.cut_log = escalate, cut_log
        self.block, self.laptop_at = block, laptop_at
        self.sessions = {}          # token -> Login
        self.due = {}               # laptop -> {"at": when, "users": set of users to cut with it}
        self.cut, self.cut_users = set(), set()
        self.guesses = {}           # source -> wrong passwords it has sent for fake names
        self.block_due, self.blocked = {}, set()    # source -> when to block it; sources blocked
        # token -> the fake Login it belongs to, so riding a planted fake session cookie is a touch.
        self.fake_cookies = ({fake_session_token(secret, x.service, x.user): x for x in fake}
                             if secret else {})

    def _log_cut(self, target):
        if self.cut_log:
            self.cut_log({"at": datetime.now(timezone.utc).isoformat(), "target": target, "action": "cut"})

    def _schedule(self, laptop, user=None):
        """Schedule a laptop's cut, and with it the user's sessions if a fake of theirs was used, so a thief off
        the laptop is stopped too (CONTRACTS §4)."""
        if laptop in self.cut:
            return
        due = self.due.setdefault(laptop, {"at": self.clock() + self.delay, "users": set()})
        if user:
            due["users"].add(user)

    def _guessed(self, source):
        """A wrong password for a fake name. It counts against whoever sent it: anyone can guess at a name, so
        it says nothing about the laptop or person the fake is named after (founder, 2026-12-31)."""
        self.guesses[source] = self.guesses.get(source, 0) + 1
        if self.guesses[source] < self.escalate:
            return
        del self.guesses[source]
        laptop = self.laptop_at(source)
        if laptop:
            self._schedule(laptop)
        elif source not in self.blocked:
            self.block_due.setdefault(source, self.clock() + self.delay)
        self.settle()

    def settle(self):
        """Make the cuts that are due. Call it on a timer: an intruder may never try again."""
        for source, at in list(self.block_due.items()):
            if self.clock() >= at:
                del self.block_due[source]
                self.blocked.add(source)
                self.block(source)
                self._log_cut({"source": source})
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
            fakes = self.fake[who]
            fake = next((x for x in fakes if _password_matches(x, password)), None)
            # A fake username is itself a decoy, so any attempt on it is a signal (CONTRACTS 3-4, founder
            # 2026-12-28). Its own planted password is a `login`: whoever has it read the laptop -> immediate
            # alarm and cut. Any other password is a `visit` (Warn): people fat-finger, so one does not cut,
            # but at `escalate` of them the source is cut (see _guessed).
            if fake:
                self._touch("login", service, user, source, fake.laptop)
                self._schedule(fake.laptop, user)
                self.settle()
            else:
                self._touch("visit", service, None, source, fakes[0].laptop)
                self._guessed(source)
            return None
        login = self.real.get(who)
        if login is None or not hmac.compare_digest(login.password.encode(), password.encode()):
            return None
        if login.laptop in self.cut or login.user in self.cut_users or source in self.blocked:
            return None
        token = secrets.token_urlsafe(32)
        self.sessions[token] = login
        return token

    def enforce_cut(self, target):
        """Re-assert a cut decided earlier (e.g. replayed from the controller's journal after a restart),
        without a fresh alarm or schedule: mark the laptop, user or source cut so it is refused again at once."""
        (kind, who), = target.items()
        if kind == "laptop":
            self.cut.add(who)
        elif kind == "user":
            self.cut_users.add(who)
        elif kind == "source":
            self.blocked.add(who)

    def valid(self, service, token, source=None) -> str | None:
        """Whose session this is, if it still stands. A presented fake session cookie is a touch: whoever
        rides it has read the laptop, so it alarms and the laptop AND the user are cut, like a fake login
        (the user is named so a copy-elsewhere cut ends their sessions too). source: where the request came
        from, for the touch."""
        self.settle()
        login = self.sessions.get(token)
        stands = (login and login.service == service and source not in self.blocked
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
