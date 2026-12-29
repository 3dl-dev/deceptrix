"""How many fakes survive a filter that keeps at least 90% of the real hosts."""
import math
from bisect import bisect_right
from dataclasses import dataclass


@dataclass(frozen=True)
class Result:
    kept: int
    catch_rate: float
    fake_share: float


def rank(score: float, fake_scores: list[float]) -> float:
    """Share of fakes that survive if the threshold sits exactly at this score."""
    ordered = sorted(fake_scores)
    return bisect_right(ordered, score) / len(ordered)


def gate(real_ranks: list[float], fakes: int) -> Result:
    kept = math.ceil(len(real_ranks) * 9 / 10)
    passing = sorted(real_ranks)[kept - 1]
    surviving = passing * fakes
    return Result(kept, 1 - passing, surviving / (surviving + kept))
