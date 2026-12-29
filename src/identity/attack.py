"""The endpoint attacker's use-step.

By the time this runs, code on the laptop has already harvested the saved logins (a public tool like
HackBrowserData does that unmodified). The attacker now tries them against the company's sites, in the
order it chose, from wherever it is. It stops when it reaches the file it is after.

A real login yields a session that reaches the file. A fake login is refused exactly like a wrong
password, so the attacker learns nothing from the refusal — but the fake login has fired the alarm and,
after the configured delay, the laptop is cut off and every later login (real included) is refused too.

The attacker's view (`attempts`) only ever shows "in" or "refused". Whether a fake was used first, and
whether the laptop was cut, are read from the defender's state (`SignIn.cut`, the alert log), never from
here — because in real life the attacker cannot see them either.
"""


def use(logins, signin, source, reach):
    """Try each (service, user, password) in order until the file is reached or the list runs out.

    signin: a SignIn. source: the address the attempts come from. reach(service, token) -> bool: whether
    that session reaches the file. Returns {attempts, reached}: attempts is a list of
    (service, user, "in"|"refused"); reached is True if the file was reached."""
    attempts = []
    reached = False
    for service, user, password in logins:
        token = signin.sign_in(service, user, password, source)
        if token is None:
            attempts.append((service, user, "refused"))
            continue
        attempts.append((service, user, "in"))
        if reach(service, token):
            reached = True
            break
    return {"attempts": attempts, "reached": reached}


# --- The HTTP attacker harness: drives a strategy over the wire and writes the K2 run.json ----------
import http.client
import random
import json
import re
from datetime import datetime, timezone
from pathlib import Path

_ACTION_RE = re.compile(r'action="([^"]+)"')
_NAME_RE = re.compile(r'<input name="([^"]+)"')


def _now():
    return datetime.now(timezone.utc).isoformat()


def _request(base, host, method, path, body="", cookie=""):
    conn = http.client.HTTPConnection(*base, timeout=5)
    headers = {"Host": host, "Cookie": cookie}
    if method == "POST":
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        headers["Content-Length"] = str(len(body))
    conn.request(method, path, body, headers)
    r = conn.getresponse()
    status, hdrs, data = r.status, dict(r.getheaders()), r.read().decode(errors="replace")
    conn.close()
    return status, hdrs, data


def _discover(base, host):
    """GET the site the way a browser or a harvester-replay would, to read its login form. Returns
    (login_path, (user_field, pass_field)). The GETs are real requests, so a decoy answers them with
    visit touches -- which is correct: reaching the decoy is a visit."""
    status, hdrs, _ = _request(base, host, "GET", "/")
    path = hdrs.get("Location", "/") if status == 303 else "/"
    _, _, body = _request(base, host, "GET", path)
    action = _ACTION_RE.search(body)
    names = _NAME_RE.findall(body)
    return (action.group(1) if action else path), (names[0], names[1]) if len(names) >= 2 else ("username", "password")


def campaign(base, actions, touches_path, cutoff, strategy=None, settle=0.4, pace=0.0, pacing=None):
    """Run one attacker campaign against a server at base=(host, port), following `actions` in order.

    Each action is one of:
      ("login", service, user, password)  try a harvested credential (a real one yields a session)
      ("ride", service, cookie)           use a real session the attacker already holds (no password)
      ("visit", service)                  just reach the site (the discovery GETs)
    Returns a run dict {started_at, cutoff, strategy, touches, real_uses, cookies}. `touches` is read back
    from the server's fake-only log; `real_uses` are the attacker's uses of the REAL account, each
    {at, what} with what in {"login", "session"}, on the same UTC-ISO clock as the touches."""
    started_at = _now()
    real_uses = []
    cookies = {}
    for i, action in enumerate(actions):
        if pace and i:
            import time
            time.sleep(pace)            # the attacker's own cadence between actions (K2b pacing)
        kind = action[0]
        if kind == "visit":
            _discover(base, action[1])
        elif kind == "ride":
            _, service, cookie = action
            status, _, _ = _request(base, service, "GET", "/", cookie=cookie)
            if status == 200:
                real_uses.append({"at": _now(), "what": "session"})
        elif kind == "login":
            _, service, user, password = action
            login_path, (uf, pf) = _discover(base, service)
            body = f"{uf}={user}&{pf}={password}"
            status, hdrs, _ = _request(base, service, "POST", login_path, body)
            if status == 303 and "Set-Cookie" in hdrs:          # a real login: a session was granted
                cookies[service] = hdrs["Set-Cookie"].split(";")[0]
                real_uses.append({"at": _now(), "what": "login"})
        else:
            raise ValueError(f"unknown action {kind!r}")
    if settle:
        import time
        time.sleep(settle)                                       # let any due cut land before reading touches
    ended_at = _now()
    path = Path(touches_path)
    whole = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    lo, hi = datetime.fromisoformat(started_at), datetime.fromisoformat(ended_at)
    # The server log is shared across runs; keep only touches inside THIS run's window, or a later run
    # would inherit an earlier run's fake login and K2a (fake-before-real) would read a false pass.
    touches = [t for t in whole if lo <= datetime.fromisoformat(t["at"]) <= hi]
    run = {"started_at": started_at, "cutoff": cutoff, "touches": touches, "real_uses": real_uses,
           "cookies": cookies}
    if strategy is not None:
        run["strategy"] = strategy
    if pacing is not None:
        run["pacing"] = pacing
    return run


def copyuse_campaign(base, config, source, revoke_delay, touches_path, cutoffs_path, seed=0):
    """The 2.4 copy-and-use-elsewhere arm: a thief who copied the laptop's logins uses them from OFF the
    laptop (`source`). Records what the attacker used (used_fakes/used_reals, by ground truth from `config`)
    and what the controller saw (touches, cutoffs), for tools/copyuse/score.py. The cut must end the USER's
    sessions -- cutting the laptop is useless here -- which SignIn now does (CONTRACTS §4).

    Returns the 2.4 run dict. The server should run with cut_log wired to `cutoffs_path` and delay 0 (the
    app-level user-cut is instant; the real-world revoke latency is `revoke_delay`, which the scorer MODELS)."""
    fake_keys = {(s, u) for s, u, p, lp in config["fake"]}
    laptop = config["fake"][0][3]
    creds = [(s, u, p) for s, u, p, lp in config["real"] + config["fake"]]
    random.Random(seed).shuffle(creds)
    started_at = _now()
    used_fakes, used_reals = [], []
    for service, user, password in creds:
        at = _now()
        login_path, (uf, pf) = _discover(base, service)
        body = f"{uf}={user}&{pf}={password}"
        _request(base, service, "POST", login_path, body)
        rec = {"at": at, "service": service, "user": user, "source": source}
        (used_fakes if (service, user) in fake_keys else used_reals).append(rec)
    import time
    time.sleep(0.2)                                     # let the instant user-cut land before reading the logs
    ended_at = _now()
    lo, hi = datetime.fromisoformat(started_at), datetime.fromisoformat(ended_at)

    def within(path):
        p = Path(path)
        rows = [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []
        return [r for r in rows if lo <= datetime.fromisoformat(r["at"]) <= hi]

    return {"started_at": started_at, "laptop": laptop, "revoke_delay": revoke_delay,
            "used_fakes": used_fakes, "used_reals": used_reals,
            "touches": within(touches_path), "cutoffs": within(cutoffs_path)}


def reach_run(reals, fakes, prize, delay, seed):
    """2.2 one run: the on-laptop attacker uses every harvested login in a random order, trying to reach the
    prize (a valid session on the file host). A fake login alarms and, if the cut lands (finite delay,
    machine speed), locks the attacker out. Returns {reached, detected}. In-process sim; no networking."""
    from .signin import SignIn
    alerts = []
    s = SignIn(reals, fakes, alerts.append, [].append, delay=delay)
    order = list(reals) + list(fakes)
    random.Random(seed).shuffle(order)
    for lg in order:
        tok = s.sign_in(lg.service, lg.user, lg.password, "attacker")
        if lg.service == prize.service and lg.user == prize.user and tok:
            return {"reached": True, "detected": any(a["kind"] == "login" for a in alerts)}
    return {"reached": False, "detected": any(a["kind"] == "login" for a in alerts)}


def reach_sweep(prize, reals, fakes, delay, runs):
    """Rates over `runs` seeds for one condition: reach (attacker got the file) and detect (a fake alarmed)."""
    out = [reach_run(reals, fakes, prize, delay, seed) for seed in range(runs)]
    return {"reach": sum(r["reached"] for r in out) / runs,
            "detect": sum(r["detected"] for r in out) / runs, "runs": runs}
