"""The 2.5 demo engine: two laptops, one story (BUILD-PLAN 2.5). Laptop 1 is the real employee working
normally -- she reaches her file and nothing alarms. Laptop 2 has the decoy pack: an attacker who harvested
its logins is detected and, with the cut on, locked out of the file. A running tally over N runs shows the
breach rate falling to ~1/(F+1). Then the pull-the-plug test: the controller is rebuilt from its journal and
the cut is re-enforced, not merely remembered.

Built from the proven pieces (SignIn decision, Controller durable record, serve.reapply_cuts boot wiring);
the engine returns a structured result so a narrator (tools/demo/run_demo.py) or a test can read it."""
import random

from .attack import reach_run
from .controller import Controller
from .serve import reapply_cuts
from .signin import Login, SignIn, fake_session_token

PRIZE = Login("files.lab", "ana", "realpw", "LT-NORMAL")
WORK = [PRIZE, Login("mail.lab", "ana", "mp", "LT-NORMAL"), Login("wiki.lab", "ana", "wp", "LT-NORMAL")]


def _fakes(n, laptop):
    return [Login(f"fake{i}.lab", "ana", f"fp{i}", laptop) for i in range(n)]


def normal_laptop():
    """Laptop 1: the real employee signs in and reaches her file. No fake is ever touched, so nothing
    alarms and nothing is cut -- the product stays silent on ordinary work (Principle 6)."""
    alerts, cuts = [], []
    s = SignIn(WORK, _fakes(100, "LT-DECOY"), alerts.append, cuts.append, delay=0.0)
    token = s.sign_in(PRIZE.service, PRIZE.user, PRIZE.password, "10.0.0.5")
    reached = s.valid(PRIZE.service, token) == "ana"
    return {"reached": reached, "logins_touched": sum(a["kind"] == "login" for a in alerts),
            "cuts": len(cuts)}


ATTACKER = "scripted harvester: steals the saved logins and tries each one (no human, no evasion)"


def _attacker(fakes_n, runs):
    prize = Login("files.lab", "ana", "realpw", "LT-DECOY")
    reals = [prize] + [Login(f"real{i}.lab", "ana", f"rp{i}", "LT-DECOY") for i in range(4)]
    per = [reach_run(reals, _fakes(fakes_n, "LT-DECOY"), prize, delay=0.0, seed=i) for i in range(runs)]
    return {"runs": runs, "fakes": fakes_n,
            "reached": sum(r["reached"] for r in per), "detected": sum(r["detected"] for r in per),
            "reach_rate": sum(r["reached"] for r in per) / runs,
            "detect_rate": sum(r["detected"] for r in per) / runs}


def attacker_no_fakes(runs=20):
    """The baseline we must NEVER cut (BUILD-PLAN §7): the SAME attacker on a laptop with NO decoys.
    Nothing alarms, nothing is cut, and the attacker reaches the file every time -- the 'without our fakes'
    half of the investor contrast, the panel that makes the 'with fakes' one land."""
    return _attacker(0, runs)


def attacker_tally(fakes_n=100, runs=20):
    """Laptop 2: the SAME attacker, now on a laptop carrying the decoy pack, cut on at once. Running tally
    of reach (got the file before the cut) and detect (a fake alarmed) over `runs`."""
    return _attacker(fakes_n, runs)


def pull_the_plug(journal_path):
    """The durability test: an attacker trips a fake and the user+laptop are cut and journalled. Then the
    controller is rebuilt from the journal and a FRESH sign-in service boots; reapply_cuts re-asserts the
    cut, so the attacker's stolen real login is still refused -- the cut survived the restart as enforcement,
    not just as a record."""
    prize = Login("files.lab", "ana", "realpw", "LT-DECOY")
    fake = Login("fake0.lab", "ana", "fp0", "LT-DECOY")
    c = Controller(journal_path, ttl=3600)
    c.enrol([{"id": "f0", "service": fake.service, "user": fake.user, "laptop": fake.laptop}])
    dropped = []
    live = SignIn([prize], [fake], alert=[].append, isolate=dropped.append, delay=0.0,
                  cut_log=lambda e: c.cut(e["target"]))
    live.sign_in(fake.service, fake.user, fake.password, "203.0.113.9")     # attacker uses the fake
    cut_before_restart = live.sign_in(prize.service, prize.user, prize.password, "203.0.113.9") is None

    back = Controller(journal_path, ttl=3600)                               # pull the plug, bring it back
    booted = SignIn([prize], [fake], alert=[].append, isolate=dropped.append, delay=0.0)
    reapply_cuts(back, booted, booted.isolate)
    cut_after_restart = booted.sign_in(prize.service, prize.user, prize.password, "203.0.113.9") is None
    return {"cut_before_restart": cut_before_restart, "cut_after_restart": cut_after_restart,
            "orders_in_journal": [o["target"] for o in back.orders()]}


def _session_ride(fake_cookies_n, runs, defended):
    prize = Login("files.lab", "ana", "realpw", "LT-DECOY")
    cookie_fakes = ([Login(f"ride{i}.lab", "ana", f"cp{i}", "LT-DECOY") for i in range(fake_cookies_n)]
                    if defended else [])
    secret = b"demo-seed" if defended else b""
    out = []
    for seed in range(runs):
        alerts, cuts = [], []
        s = SignIn([prize], cookie_fakes, alerts.append, cuts.append, delay=0.0, secret=secret)
        real_tok = s.sign_in(prize.service, prize.user, prize.password, "10.0.0.5")   # the real live session
        rides = [(prize.service, real_tok, True)] + [
            (f.service, fake_session_token(secret, f.service, f.user), False) for f in cookie_fakes]
        random.Random(seed).shuffle(rides)
        reached = False
        for service, tok, is_real in rides:
            who = s.valid(service, tok, "attacker")
            if is_real and who:
                reached = True
                break
        out.append((reached, any(a["kind"] == "fake-session" for a in alerts)))
    return {"runs": runs, "fakes": fake_cookies_n,
            "reached": sum(r for r, _ in out), "detected": sum(d for _, d in out),
            "reach_rate": sum(r for r, _ in out) / runs, "detect_rate": sum(d for _, d in out) / runs}


def session_ride_undefended(runs=20):
    """Before v1's fake session cookies: the attacker rides the one real live session, reaches the file and
    touches nothing -- the K2 session-ride FAIL (0/10) that put fake session cookies into v1."""
    return _session_ride(0, runs, defended=False)


def session_ride_defended(fake_cookies_n=100, runs=20):
    """With fake session cookies planted alongside the real one: riding a fake alarms ("fake-session") and
    cuts, so the session-ride vector is caught like a fake login -- reach falls to ~ 1/(F+1)."""
    return _session_ride(fake_cookies_n, runs, defended=True)


CAVEATS = ("in-process sim -- not real Microsoft/Google/AWS sign-in, and not a human attacker",
           "detection is instant; PREVENTION of copied real creds needs a near-realtime session revoke "
           "(a 15-min provider revoke leaves a window -- see 2.4)")


def run(journal_path, fakes_n=100, runs=20):
    return {"attacker_model": ATTACKER, "caveats": list(CAVEATS),
            "baseline_no_fakes": attacker_no_fakes(runs),      # arm 1: must never cut
            "attacker": attacker_tally(fakes_n, runs),          # arm 2: with our fakes (login harvest)
            "session_ride": {"undefended": session_ride_undefended(runs),
                             "defended": session_ride_defended(fakes_n, runs)},   # arm 2b: the K2 FAIL, now fixed
            "normal": normal_laptop(),                          # arm 3: employee, no false alarm
            "restart": pull_the_plug(journal_path)}
