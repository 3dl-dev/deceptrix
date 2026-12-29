"""Development scoreboard: `python3 -m score.run`. Never opens the sealed test set."""
import hashlib
import json
import time
from collections import Counter
from dataclasses import replace
from pathlib import Path
from statistics import median

from hunt.classifier import train
from hunt.features import features
from hunt.simple import rarity
from world import model as m
from world.check import check
from world.generate import Generator
from world.ingest import build_world

from .scoreboard import gate, rank

REPO = Path(__file__).resolve().parents[2]
DOMAIN = "3dl.test"
FAKE_BASE = 1000  # keeps fake ids clear of real ones
POPULATIONS = (500, 5_000, 10_000, 1_000_000)
ID_FIELDS = ("id", "host_id", "account_id", "service_id", "owner_account_id", "share_id",
             "person_id", "owner_person_id")
COLLECTIONS = ("people", "hosts", "services", "accounts", "credentials", "shares", "files", "events")


def anonymise(world, salt):
    """Opaque shuffled ids, so an outside filter cannot tell real from fake by numbering."""
    def hide(value):
        return value and hashlib.sha256(f"{salt}:{value}".encode()).hexdigest()[:16]

    changed = {}
    for name in COLLECTIONS:
        items = []
        for item in getattr(world, name):
            values = {f: hide(getattr(item, f)) for f in ID_FIELDS if hasattr(item, f)}
            if hasattr(item, "mentions"):
                values["mentions"] = tuple(map(hide, item.mentions))
            items.append(replace(item, **values))
        changed[name] = sorted(items, key=lambda x: x.id)
    return replace(world, **changed), {hide(h.id): h.id for h in world.hosts}


def merge(a, b):
    return replace(a, **{n: getattr(a, n) + getattr(b, n) for n in COLLECTIONS})


def leave_one_out(raws, sample, seed, imitate_all=False):
    """Rank of each real host among fakes.

    The attacker's classifier never trains on the host being ranked. By default the
    generator never sees it either; imitate_all lets it, as a deployment would.
    """
    everything = build_world(DOMAIN, raws)
    ranks = {"rarity": [], "classifier": []}
    for i in range(len(raws)):
        others = build_world(DOMAIN, raws[:i] + raws[i + 1:])
        real = everything.only(i + 1)
        indices = range(FAKE_BASE, FAKE_BASE + sample)
        seen = everything if imitate_all else others
        population = merge(Generator(seen, seed).world(indices), real)
        attacker = Generator(others, seed + b"-attacker").world(range(500))
        filters = {"rarity": rarity, "classifier": train(others, attacker)}
        for name, score in filters.items():
            scores = score(population)
            own = scores.pop(f"h{i + 1}")
            ranks[name].append(rank(own, list(scores.values())))
    return ranks


def giveaways(raws, sample, seed):
    """For each trait, the typical share of fakes that match an unseen real host. Low is a tell."""
    everything = build_world(DOMAIN, raws)
    shares = {}
    for i in range(len(raws)):
        others = build_world(DOMAIN, raws[:i] + raws[i + 1:])
        fakes = features(Generator(others, seed).world(range(sample))).values()
        counts = Counter((k, v) for f in fakes for k, v in f.items())
        for k, v in features(everything.only(i + 1))[f"h{i + 1}"].items():
            shares.setdefault(k, []).append(counts[k, v] / sample)
    return sorted((median(v), k) for k, v in shares.items())


def main():
    raws = [json.loads(p.read_text()) for p in sorted((REPO / "data/real/dev").glob("*.json"))]
    sample, seeds = 20_000, [b"dev-1", b"dev-2", b"dev-3"]
    started = time.time()
    broken = check(Generator(build_world(DOMAIN, raws), seeds[0]).world(range(sample)))
    if broken:
        raise SystemExit(f"generator contradictions: {broken[:5]}")
    record = {"real_hosts": len(raws), "sample": sample, "filters": {}}
    for label, imitate_all in (("unseen", False), ("imitated", True)):
        for seed in seeds:
            for name, ranks in leave_one_out(raws, sample, seed, imitate_all).items():
                record["filters"].setdefault(f"{label}/{name}", []).append(ranks)
                print(f"  {label}/{name} {seed.decode()}: ranks "
                      f"{[round(r, 4) for r in ranks]}", flush=True)
    print(f"DEVELOPMENT run, {len(raws)} real hosts, {sample} sampled fakes")
    print("unseen: generator never saw the scored host. imitated: it did, as in deployment.")
    for name, runs in record["filters"].items():
        for n in POPULATIONS:
            shares = [gate(r, n).fake_share for r in runs]
            print(f"{name:19} {n:>9} fakes: fake share of survivors "
                  f"worst {min(shares):.4f} best {max(shares):.4f}")
        print(f"{name:19} catch rate: {max(gate(r, 1).catch_rate for r in runs):.4f} (worst seed)")
    record["giveaways"] = giveaways(raws, sample, seeds[0])
    print("traits (share of fakes matching an unseen real host):")
    for share, trait in record["giveaways"]:
        print(f"  {trait:14} {share:.4f}")
    (REPO / "runs").mkdir(exist_ok=True)
    (REPO / f"runs/dev-{int(started)}.json").write_text(json.dumps(record))
    print(f"{time.time() - started:.0f}s")


if __name__ == "__main__":
    main()
