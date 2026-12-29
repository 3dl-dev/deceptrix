import pytest
from test_generate import raw

from score.final import evaluate, external, main

DEV = [raw(f"d{i}", 1_700_000_000 + i * 10**6) for i in range(3)]
TEST = [raw(f"t{i}", 1_705_000_000 + i * 10**6) for i in range(3)]


def perfect(reals):
    """Stands in for a filter that knows the answer by hostname."""
    return lambda world: {h.id: 0.0 if h.hostname in reals else 1.0 for h in world.hosts}


def test_a_filter_that_knows_the_real_hosts_leaves_no_fakes():
    out = evaluate(DEV, TEST, {"oracle": (perfect({"t0", "t1", "t2"}), 50)}, [b"s"], False)
    assert out["oracle"][0] == [0, 0, 0]


def test_a_blind_filter_lets_everything_through():
    blind = lambda world: {h.id: 0.0 for h in world.hosts}
    out = evaluate(DEV, TEST, {"blind": (blind, 50)}, [b"s", b"t"], True)
    assert out["blind"] == [[1, 1, 1], [1, 1, 1]]


def test_external_filter_output_is_mapped_back_to_real_ids():
    def run(data):
        import json
        hosts = json.loads(data)["hosts"]
        return "host_id,score\n" + "".join(f"{h['id']},{len(h['hostname'])}\n" for h in hosts)

    from world.ingest import build_world
    world = build_world("acme.test", DEV)
    assert external(run)(world) == {h.id: 2.0 for h in world.hosts}


def test_the_sealed_set_opens_only_when_asked():
    with pytest.raises(SystemExit, match="--open-sealed-set"):
        main([])
