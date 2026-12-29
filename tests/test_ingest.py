from world import model as m
from world.check import check
from world.ingest import build_world, split

T0, T1 = 1_600_000_000, 1_700_000_000

RAW = {
    "hostname": "build01", "os": "ubuntu-24.04", "created_at": T0, "collected_at": T1 + 100,
    "accounts": [{"username": "ana", "created_at": T0}],
    "services": [{"name": "sshd", "port": 22, "version": "9.6", "installed_at": T0}],
    "files": [{"path": "/home/ana/a", "owner": "ana", "created_at": T0, "modified_at": T1}],
    "logins": [{"username": "ana", "at": T1}, {"username": "gone", "at": T1}],
    "authorized_keys": [{"username": "ana", "count": 2, "modified_at": T1}],
}


def test_inventories_become_one_consistent_world():
    second = dict(RAW, hostname="files01", created_at=T0 - 50)
    world = build_world("acme.test", [RAW, second])
    assert [h.hostname for h in world.hosts] == ["build01", "files01"]
    assert len(world.credentials) == 4
    assert [e.account_id for e in world.events].count(None) == 2  # unknown user
    assert check(world) == []
    assert m.from_json(m.to_json(world)) == world


def test_the_collected_kernel_is_carried_onto_the_host():
    world = build_world("acme.test", [dict(RAW, kernel="6.8.0-51-generic",
                                            kernel_build="#52-Ubuntu SMP x")])
    assert world.hosts[0].kernel == "6.8.0-51-generic"
    assert world.hosts[0].kernel_build == "#52-Ubuntu SMP x"
    assert m.from_json(m.to_json(world)) == world


def test_a_missing_kernel_is_an_empty_string_not_an_error():
    world = build_world("acme.test", [RAW])  # RAW has no kernel key
    assert world.hosts[0].kernel == "" and world.hosts[0].kernel_build == ""


def test_split_is_stable_and_uses_both_sides():
    names = [f"host{i}" for i in range(40)]
    first = [split(n, "salt") for n in names]
    assert first == [split(n.upper(), "salt") for n in names]
    assert set(first) == {"dev", "test"}
