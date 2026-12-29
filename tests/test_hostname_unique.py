"""Regression: a learned token like "db1" must not collide with role "db" + suffix "1".
That collision produced a duplicate-hostname contradiction that crashed `make dev`."""
from world.check import check
from world.generate import Generator
from world.ingest import build_world


def _raw(host):
    return {"hostname": host, "os": "ubuntu-24.04", "created_at": 1_700_000_000,
            "collected_at": 1_766_000_000,
            "accounts": [{"username": "root", "created_at": 1_700_000_000}],
            "services": [{"name": "sshd", "port": 22, "version": "9.6", "installed_at": 1_700_000_000}],
            "files": [], "logins": [], "authorized_keys": []}


def test_learned_token_does_not_collide_with_role_plus_digit():
    # "db1" is learned as a role AND arises as role "db" (a base role) + suffix "1".
    world = build_world("acme.test", [_raw("db1"), _raw("web2"), _raw("app")])
    broken = check(Generator(world, b"seed").world(range(30_000)))
    dupes = [v for v in broken if v.code == "duplicate-hostname"]
    assert not dupes, dupes[:3]
