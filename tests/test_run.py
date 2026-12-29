from test_generate import raw

from hunt.simple import rarity
from score.run import anonymise, leave_one_out
from world.ingest import build_world


def test_anonymise_hides_ids_and_order_but_keeps_the_links():
    world = build_world("acme.test", [raw(f"r{i}", 1_700_000_000 + i) for i in range(5)])
    hidden, back = anonymise(world, salt=1)
    assert sorted(back.values()) == [h.id for h in world.hosts]
    assert not {h.id for h in hidden.hosts} & {h.id for h in world.hosts}
    ids = {x.id for x in hidden.accounts}
    assert all(c.account_id in ids for c in hidden.credentials)
    assert all(e.account_id in ids for e in hidden.events)


def test_leave_one_out_ranks_every_real_host_once():
    raws = [raw(f"r{i}", 1_700_000_000 + i * 10**6) for i in range(3)]
    out = leave_one_out(raws, sample=200, seed=b"s")
    assert set(out) == {"rarity", "classifier"}
    assert all(len(ranks) == 3 and all(0 <= r <= 1 for r in ranks) for ranks in out.values())
