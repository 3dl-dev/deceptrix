"""Plans one employee's laptop in the lab: which logins it holds, real and fake, and the matching
settings for the site server. Real and fake differ in one thing only: which list the server has them in."""
import sqlite3
from dataclasses import dataclass
from datetime import timedelta, timezone

from world.seed import stream

from . import cookies, edge, passwords
from .passwords import Saved
from .records import fakes, person
from .sites import Site
from .traces import history

EASTERN = timezone(timedelta(hours=-5))
LETTERS = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


@dataclass(frozen=True)
class Plan:
    config: dict
    saved: list
    secret: bytes


def _names(rng, words, count):
    single, double = list(words), [f"{a}-{b}" for a in words for b in words if a != b]
    if count > len(single) + len(double):
        raise ValueError(f"{len(words)} words name at most {len(single) + len(double)} sites")
    return rng.sample(single + double, count)


def plan(real, fake, domain, user, laptop, words, secret, now, delay=0) -> Plan:
    rng = stream(secret, "laptop", 0)
    hosts = [f"{n}.{domain}" for n in _names(rng, words, real + fake)]
    records = person(hosts[:real], secret, now)
    records += fakes(records, hosts[real:], secret, now)
    genuine = set(hosts[:real])
    rng.shuffle(records)
    saved = []
    for record in records:
        site = Site(record.service, words, secret, None)
        password = "".join(rng.choice(LETTERS) for _ in range(rng.randrange(10, 17)))
        saved.append(Saved(site, user, password, record,
                           history(record, secret, now, site.pages, (site.login_path, site.name))))
    rows = [[s.site.host, user, s.password, laptop] for s in saved]
    return Plan({"words": sorted(words), "secret": secret.hex(), "delay": delay,
                 "real": [r for r in rows if r[0] in genuine], "fake": [r for r in rows if r[0] not in genuine]},
                saved, secret)


def write_profile(p: Plan, folder, key, zone=EASTERN):
    """folder: a profile Edge made, with an empty History, Login Data and Network/Cookies."""
    for name, fill in (("History", lambda db: edge.write(db, [s.visits for s in p.saved], p.secret, zone)),
                       ("Login Data", lambda db: passwords.write(db, p.saved, key, p.secret)),
                       ("Network/Cookies", lambda db: cookies.write(db, p.saved, key, p.secret))):
        db = sqlite3.connect(folder / name)
        fill(db)
        db.close()
