"""The scored run: real hosts from the sealed test set, including the held-out filter.

Run once per generator freeze. Anything changed after seeing its output is tuned to it.
"""
import csv
import io
import json
import subprocess
import sys
import time
from pathlib import Path

from hunt.classifier import train
from hunt.llm import ask_local, judge
from hunt.simple import rarity
from world.generate import Generator
from world.ingest import build_world
from world.model import to_json

from .run import DOMAIN, FAKE_BASE, POPULATIONS, REPO, anonymise, merge
from .scoreboard import gate, rank

SEALED = Path.home() / "deceptrix-sealed"


def external(run):
    """A filter that only sees the data format: ids anonymised, JSON in, CSV out."""
    def score(world):
        hidden, back = anonymise(world, salt=time.time_ns())
        rows = csv.reader(io.StringIO(run(to_json(hidden))))
        return {back[r[0]]: float(r[1]) for r in rows if r and r[0] in back}

    return score


def run_heldout(data):
    """No network, read-only, unprivileged."""
    done = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", "--read-only", "--user", "65534",
         "--memory", "8g", "-v", f"{SEALED}/heldout/filter.py:/filter.py:ro", "python:3.12-slim",
         "python3", "-I", "/filter.py"],
        input=data, capture_output=True, text=True, timeout=600, check=True)
    return done.stdout


def evaluate(dev, test, filters, seeds, imitate_all):
    """filters: name -> (score function, number of fakes to sample).

    Returns name -> one list of real-host ranks per seed.
    """
    reals = build_world(DOMAIN, dev + test).only(0)
    for i in range(len(dev), len(dev) + len(test)):
        reals = merge(reals, build_world(DOMAIN, dev + test).only(i + 1))
    target = build_world(DOMAIN, dev + test if imitate_all else dev)
    out = {}
    for seed in seeds:
        generator = Generator(target, seed)
        for name, (score, sample) in filters.items():
            fakes = generator.world(range(FAKE_BASE, FAKE_BASE + sample))
            scores = score(merge(fakes, reals))
            own = [scores.pop(h.id) for h in reals.hosts]
            others = list(scores.values())
            out.setdefault(name, []).append([rank(s, others) for s in own])
    return out


def _load(folder):
    return [json.loads(p.read_text()) for p in sorted(folder.glob("*.json"))]


def main(argv):
    if argv != ["--open-sealed-set"]:
        raise SystemExit("This reads the sealed test set. Pass --open-sealed-set once the "
                         "generator is frozen.")
    dev, test = _load(REPO / "data/real/dev"), _load(SEALED / "test")
    attacker = Generator(build_world(DOMAIN, dev), b"attacker").world(range(500))
    filters = {
        "heldout": (external(run_heldout), 20_000),
        "rarity": (rarity, 20_000),
        "classifier": (train(build_world(DOMAIN, dev), attacker), 20_000),
        "model": (lambda w: judge(w, ask_local, REPO / "runs/llm-cache"), 500),
    }
    record = {}
    for label, imitate_all in (("unseen", False), ("imitated", True)):
        record[label] = evaluate(dev, test, filters, [b"final-1", b"final-2", b"final-3"],
                                 imitate_all)
        for name, runs in record[label].items():
            worst = max(runs, key=lambda r: gate(r, 1).catch_rate)
            line = " ".join(f"{n}:{gate(worst, n).fake_share:.4f}" for n in POPULATIONS)
            print(f"{label}/{name}: worst-seed fake share {line}; "
                  f"catch rate {gate(worst, 1).catch_rate:.5f}", flush=True)
    (REPO / f"runs/final-{int(time.time())}.json").write_text(json.dumps(record))


if __name__ == "__main__":
    main(sys.argv[1:])
