"""Study a person's saved logins without showing them to anyone.

Reads what tools/collect/logins.py prints, from a pipe. The model the person hosts says what kinds of
login there are, code here draws fakes from those kinds, and the result goes back down the pipe. Nothing
is written to disk or logged. LOCAL_MODEL names a command that takes a chat request on its input and
gives the model's reply on its output; it must never lead to a model someone else runs."""
import json
import math
import os
import random
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import numpy as np

DAY = 24          # everything outside the question is in hours
PAIR = {"type": "array", "items": {"type": "number"}, "minItems": 2, "maxItems": 2}
KIND = {"type": "object", "additionalProperties": False, "required": ["what", "share", "saved_days", "idle_days", "uses"],
        "properties": {"what": {"type": "string"}, "share": {"type": "number"}, "saved_days": PAIR,
                       "idle_days": {"anyOf": [PAIR, {"type": "null"}]}, "uses": PAIR}}
SCHEMA = {"type": "object", "additionalProperties": False, "required": ["groups"],
          "properties": {"groups": {"type": "array", "items": KIND, "minItems": 1, "maxItems": 8}}}
ASK = """Each line is one password saved in a person's browser: days since last used (never = not used since \
it was saved), days since saved, times used.

{rows}

Sort them into 2 to 8 kinds of login that behave alike, so that new logins drawn evenly on a log scale from \
your ranges would look like more of the same person's. Watch for many saved on one day (an import), many never \
used, and a few used constantly. For each kind give: what (a few words), share (all shares add to 1), \
saved_days [low, high], idle_days [low, high] or null if never used, uses [low, high]. Ranges should fit the \
bulk of the kind, not stretch to cover one odd login."""


def ask(logins, command):
    rows = "\n".join(f"{'never' if idle is None else round(idle / DAY, 2)}, {round(saved / DAY, 2)}, {uses}"
                     for idle, saved, uses in logins)
    request = {"messages": [{"role": "user", "content": ASK.format(rows=rows)}], "max_tokens": 2000,
               "reasoning_effort": "off", "response_format": {"type": "json_schema", "json_schema": {"name": "kinds", "schema": SCHEMA}}}
    done = subprocess.run([command], input=json.dumps(request), capture_output=True, text=True, timeout=240)
    if done.returncode:
        raise ValueError("the local model could not be reached")
    try:
        return read_answer(json.loads(done.stdout)["choices"][0]["message"]["content"])
    except (KeyError, IndexError, TypeError, json.JSONDecodeError):
        raise ValueError("the local model gave no usable answer") from None


def read_answer(text):
    try:
        groups = json.loads(text)["groups"]
        for g in groups:
            for low, high in (g["saved_days"], g["uses"], g["idle_days"] or (0, 0)):
                if not 0 <= low <= high:
                    raise ValueError
        if not sum(g["share"] for g in groups) > 0 or min(g["share"] for g in groups) < 0:
            raise ValueError
        return groups
    except (KeyError, TypeError, ValueError):
        raise ValueError("the local model gave no usable answer") from None


def _apart(kind, login):
    """How far a login lies outside a kind's ranges, in log units; 0 is inside."""
    idle, saved, uses = login
    pairs = [(kind["saved_days"], saved / DAY), (kind["uses"], uses)]
    if idle is not None:
        pairs.append((kind["idle_days"], idle / DAY))
    logs = [[math.log(v + 0.01) for v in (low, x, high)] for (low, high), x in pairs]
    return sum(max(low - x, x - high, 0) for low, x, high in logs)


def _shape(group):
    """Middle and scatter of a kind's logins, in logs of hours idle, hours since saved and uses."""
    a = np.log(0.01 + np.array([[saved if idle is None else idle, saved, uses] for idle, saved, uses in group], float))
    off = a - a.mean(0)
    # a kind with few logins says little about its scatter: lean on a guess worth three logins, no wider than the kind
    guess = np.diag(np.minimum(np.ptp(a, axis=0) / 2, 1) ** 2)
    return {"middle": a.mean(0).tolist(), "scatter": ((off.T @ off + 3 * guess) / (len(a) + 3)).tolist()}


def count(kinds, logins):
    """The model says what kinds there are; the share and the range of each are measured here."""
    members = {}
    for login in logins:
        never = login[0] is None
        fit = [i for i, k in enumerate(kinds) if (k["idle_days"] is None) == never]
        best = min(fit, key=lambda i: _apart(kinds[i], login)) if fit else ("never used" if never else "others")
        members.setdefault(best, []).append(login)
    out = []
    for i, group in sorted(members.items(), key=lambda m: -len(m[1])):
        idle, saved, uses = zip(*group)
        out.append({"what": i if isinstance(i, str) else kinds[i]["what"], "share": round(len(group) / len(logins), 4),
                    "saved_days": [min(saved) / DAY, max(saved) / DAY],
                    "idle_days": None if idle[0] is None else [min(idle) / DAY, max(idle) / DAY],
                    "uses": [min(uses), max(uses)], "shape": _shape(group)})
    return out


def _between(rng, low, high):
    return math.exp(rng.uniform(math.log(low + 0.01), math.log(high + 0.01))) - 0.01


def draw(groups, n, rng):
    """n logins as [hours idle or None, hours since saved, uses]."""
    out, normal = [], np.random.default_rng(rng.getrandbits(64))
    for g in rng.choices(groups, [g["share"] for g in groups], k=n):
        if "shape" in g:
            point = normal.multivariate_normal(g["shape"]["middle"], g["shape"]["scatter"], check_valid="ignore")
            idle, saved, uses = (np.exp(np.minimum(point, 13)) - 0.01).tolist()
        else:
            saved, uses = _between(rng, *g["saved_days"]) * DAY, _between(rng, *g["uses"])
            idle = _between(rng, *g["idle_days"]) * DAY if g["idle_days"] else 0
        saved = max(saved, 0.1)
        if g["idle_days"] is None:
            out.append([None, round(saved, 1), 0])
        else:
            out.append([round(min(max(idle, 0), saved), 1), round(saved, 1), max(1, round(uses))])
    return out


def _bell_curve(logins, n, rng):
    """What the generator assumes today: one bell curve in log units, blind to never-used logins."""
    a = np.array([[math.log(1 + (saved if idle is None else idle)), math.log(1 + saved), math.log(1 + uses)] for idle, saved, uses in logins])
    drawn = np.random.default_rng(rng.getrandbits(64)).multivariate_normal(a.mean(0), np.cov(a.T) + 1e-6 * np.eye(3), n)
    return [[min(i, s), s, round(u)] for i, s, u in np.expm1(np.clip(drawn, 0, 20)).tolist()]


def told_apart(real, made):
    """0.5: a trained attacker cannot tell them apart. 1: always can."""
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import StratifiedKFold, cross_val_predict
    x = np.array([[idle is None, math.log(1 + (idle or 0)), math.log(1 + saved), math.log(1 + uses)] for idle, saved, uses in real + made])
    y = np.r_[np.ones(len(real)), np.zeros(len(made))]
    model = RandomForestClassifier(200, min_samples_leaf=3, class_weight="balanced", random_state=0)
    guess = cross_val_predict(model, x, y, cv=StratifiedKFold(5, shuffle=True, random_state=0), method="predict_proba")
    return round(float(roc_auc_score(y, guess[:, 1])), 3)


def study(logins, command, rng):
    if len(logins) < 20:
        raise ValueError("fewer than 20 saved logins: too few to study")
    mixed = rng.sample(logins, len(logins))
    shown, kept = mixed[::2], mixed[1::2]           # judge the model only on logins it was not shown
    with ThreadPoolExecutor(2) as pool:
        half, whole = pool.map(lambda x: count(ask(x, command), x), (shown, logins))
    return {"logins": len(logins), "groups": whole, "fakes": draw(whole, 100, rng),
            "told_apart": {"model": told_apart(kept, draw(half, 300, rng)), "bell_curve": told_apart(kept, _bell_curve(shown, 300, rng))}}


def main():
    try:
        logins = [x for browser in json.load(sys.stdin) for x in browser["logins"]]
        print(json.dumps(study(logins, os.environ["LOCAL_MODEL"], random.SystemRandom()), indent=1))
    except Exception as e:                          # never a traceback: it could repeat the data
        sys.exit(f"stopped: {e if type(e) is ValueError else type(e).__name__}")


if __name__ == "__main__":
    main()
