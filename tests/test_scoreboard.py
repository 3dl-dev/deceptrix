import pytest

from score.scoreboard import gate, rank


def test_rank_is_the_share_of_fakes_a_threshold_at_this_host_lets_through():
    assert rank(0.5, [0.1, 0.5, 0.7, 0.9]) == 0.5


def test_gate_keeps_at_least_ninety_percent_of_real_hosts():
    # 10 reals: 9 must be kept, so the 9th smallest rank is the threshold.
    ranks = [0.001 * i for i in range(1, 10)] + [1.0]
    result = gate(ranks, fakes=1_000_000)
    assert result.kept == 9
    assert result.catch_rate == pytest.approx(0.991)
    assert result.fake_share == pytest.approx(9000 / 9009)


def test_gate_with_few_reals_must_keep_them_all():
    assert gate([0.0, 0.0, 0.0, 0.2], fakes=100).kept == 4


def test_a_perfect_filter_leaves_no_fakes():
    assert gate([0.0] * 10, fakes=1_000_000).fake_share == 0
