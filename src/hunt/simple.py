"""Needs no examples: fakes are made in bulk, so a host that looks like many others is suspect."""
import math
from collections import Counter

from .features import features


def rarity(world) -> dict[str, float]:
    """Higher score means more likely fake: the host's traits are common in this population."""
    table = features(world)
    counts = Counter((k, v) for f in table.values() for k, v in f.items())
    return {host: sum(math.log(counts[k, v] / len(table)) for k, v in f.items()) / len(f)
            for host, f in table.items()}
