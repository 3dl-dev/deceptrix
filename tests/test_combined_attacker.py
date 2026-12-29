"""A WEAK attacker: it reads the two files a laptop carries -- History and Login Data -- joins them
by site, and ranks the saved logins by a single feature (or a pooled z-sum), trying both ends with
ties shared. It is a lower bound only. A model that learns the boundary does far better when the
fakes are badly drawn -- see tests/test_trained_attacker*.py -- so a low number here does NOT mean
real and fake are indistinguishable; it only means no single monotone feature sorts them out.

Speed: the features are computed from plan().saved in memory; one install is still written to real
History and Login Data files and read back, to prove the in-memory features match the files.

Two limits on any number here: plan() invents the "real" people and renders them with the same
code, so this compares real against fake, not against a real person's laptop; and the generator is
not tuned to this attacker.
"""
import json
import sqlite3
import tempfile
from pathlib import Path

from identity import passwords
from identity.edge import _micros
from identity.laptop import plan, write_profile
from test_records import NOW

DATA = Path(__file__).parent / "data"
WORDS = ["invoice", "supplier", "audit", "shipment", "payroll", "budget", "contract", "ledger",
         "travel", "warehouse", "forecast", "claims"]
REAL, FAKE = 5, 100
TRIALS = 40

SIGNALS = ["pw_uses", "created", "last_used", "pw_len",
           "h_visits", "h_forms", "h_last", "h_vcount", "h_typed", "uses_vs_forms"]


def _make(secret):
    return plan(REAL, FAKE, "corp.internal", "ana.keller", "LT-1", WORDS, secret, NOW)


def _from_saved(p):
    """Everything the attacker can get per login, computed from the plan rather than the files."""
    f = {}
    for s in p.saved:
        uses, last = passwords._uses(s)
        f[s.site.host] = {
            "created": _micros(s.record.created_at), "last_used": _micros(last),
            "pw_uses": uses, "pw_len": len(s.password),
            "h_visits": len(s.visits), "h_vcount": len(s.visits),
            "h_forms": sum(1 for v in s.visits if v.transition == "form_submit"),
            "h_typed": sum(1 for v in s.visits if v.transition == "typed" and not v.redirect),
            "h_last": max((_micros(v.visited_at) for v in s.visits), default=0)}
        f[s.site.host]["uses_vs_forms"] = f[s.site.host]["pw_uses"] - f[s.site.host]["h_forms"]
    return f


def _from_files(folder):
    """The same, read from the written History and Login Data -- used to check the in-memory path."""
    ld = sqlite3.connect(folder / "Login Data")
    f = {}
    for realm, created, last_used, uses, blob in ld.execute(
            "select signon_realm, date_created, date_last_used, times_used, password_value from logins"):
        host = realm.split("//", 1)[1].strip("/")
        f[host] = {"created": created, "last_used": last_used, "pw_uses": uses, "pw_len": len(blob),
                   "h_visits": 0, "h_vcount": 0, "h_forms": 0, "h_typed": 0, "h_last": 0}
    ld.close()
    hi = sqlite3.connect(folder / "History")
    host_of = {}
    for uid, url, vc, tc, lvt in hi.execute("select id, url, visit_count, typed_count, last_visit_time from urls"):
        host = url.split("//", 1)[1].split("/", 1)[0]
        host_of[uid] = host
        if host in f:
            f[host]["h_vcount"] += vc
            f[host]["h_typed"] += tc
            f[host]["h_last"] = max(f[host]["h_last"], lvt)
    for uid, transition in hi.execute("select url, transition from visits"):
        host = host_of.get(uid)
        if host in f:
            f[host]["h_visits"] += 1
            if transition & 0xFF == 7:
                f[host]["h_forms"] += 1
    hi.close()
    return f


def test_in_memory_features_match_the_written_files():
    # One install goes all the way to the files, so the fast in-memory path is trustworthy.
    p = _make(b"faithful")
    mem = _from_saved(p)
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        for name, sample in (("History", "edge_history_sample.json"), ("Login Data", "edge_login_sample.json")):
            db = sqlite3.connect(d / name)
            for statement in json.loads((DATA / sample).read_text())["schema"]:
                db.execute(statement)
            db.commit()
            db.close()
        (d / "Network").mkdir()                            # Edge keeps Cookies under Default/Network
        cdb = sqlite3.connect(d / "Network" / "Cookies")
        cdb.executescript((DATA / "edge_cookies_schema.sql").read_text())
        cdb.commit()
        cdb.close()
        write_profile(p, d, bytes(32))
        files = _from_files(d)
    assert mem.keys() == files.keys()
    for host in mem:
        for k in ("pw_uses", "h_visits", "h_vcount", "h_forms", "h_typed", "h_last", "created"):
            assert mem[host][k] == files[host][k], f"{host}.{k}: {mem[host][k]} vs {files[host][k]}"
        assert files[host]["pw_len"] == mem[host]["pw_len"] + 31    # v10 + 12B nonce + 16B tag
        assert abs(files[host]["last_used"] - mem[host]["last_used"]) < 1_000_000   # sub-second jitter


def _end_shares(hosts, genuine, value):
    vals = {h: value(hosts[h]) for h in hosts}

    def share(target):
        grp = [h for h in hosts if vals[h] == target]
        return sum(1 for h in grp if h in genuine) / len(grp)

    return share(max(vals.values())), share(min(vals.values()))


def test_a_single_feature_attacker_barely_beats_a_blind_pick():
    blind = REAL / (REAL + FAKE)
    totals = {f"{s}-{e}": 0.0 for s in SIGNALS + ["combined"] for e in ("hi", "lo")}
    for t in range(TRIALS):
        p = _make(f"attack-{t}".encode())
        genuine = {h for h, *_ in p.config["real"]}
        hosts = _from_saved(p)
        zs = {}
        for s in SIGNALS:
            vals = [hosts[h][s] for h in hosts]
            m = sum(vals) / len(vals)
            sd = (sum((v - m) ** 2 for v in vals) / len(vals)) ** 0.5 or 1.0
            zs[s] = {h: (hosts[h][s] - m) / sd for h in hosts}
        for s in SIGNALS:
            hi, lo = _end_shares(hosts, genuine, lambda ft, s=s: ft[s])
            totals[f"{s}-hi"] += hi
            totals[f"{s}-lo"] += lo
        combined = {h: sum(zs[s][h] for s in SIGNALS) for h in hosts}
        chi, clo = max(combined.values()), min(combined.values())
        totals["combined-hi"] += sum(1 for h in hosts if combined[h] == chi and h in genuine) / \
            sum(1 for h in hosts if combined[h] == chi)
        totals["combined-lo"] += sum(1 for h in hosts if combined[h] == clo and h in genuine) / \
            sum(1 for h in hosts if combined[h] == clo)

    rates = {k: v / TRIALS for k, v in totals.items()}
    best = max(rates.values())
    print(f"\nblind={blind:.4f}  best={best:.4f}  (TRIALS={TRIALS}, {REAL} real / {FAKE} fake)")
    for s in SIGNALS + ["combined"]:
        print(f"  {s:<14} hi={rates[s + '-hi']:.4f}  lo={rates[s + '-lo']:.4f}")
    # Catastrophe guard only; the trained attacker is the real test.
    assert best <= 0.25, f"a single-feature attacker finds a real login first {best:.3f} (blind {blind:.3f})"
