"""A fake's service versions must be drawn only from real hosts of the SAME OS -- no
Ubuntu host advertising a Debian sshd string, which "445 open"-style fingerprinting
(or just an impossible os+version pair) would catch."""
from world.generate import Generator
from world.ingest import build_world


def _raw(host, os_, ver):
    return {"hostname": host, "os": os_, "created_at": 1_700_000_000, "collected_at": 1_766_000_000,
            "accounts": [{"username": "root", "created_at": 1_700_000_000}],
            "services": [{"name": "sshd", "port": 22, "version": ver, "installed_at": 1_700_000_000}],
            "files": [], "logins": [], "authorized_keys": []}


def test_sshd_version_stays_within_the_host_os():
    raws = ([_raw(f"u{i}", "ubuntu-24.04", "9.6p1-3ubuntu13.5") for i in range(4)]
            + [_raw(f"d{i}", "debian-12", "9.2p1-2+deb12u3") for i in range(4)])
    world = build_world("acme.test", raws)
    allowed = {"ubuntu-24.04": "9.6p1-3ubuntu13.5", "debian-12": "9.2p1-2+deb12u3"}
    fakes = Generator(world, b"seed").world(range(3000))
    host_os = {h.id: h.os for h in fakes.hosts}
    produced = set()
    for s in fakes.services:
        if s.name == "sshd":
            assert s.version == allowed[host_os[s.host_id]], \
                f"{host_os[s.host_id]} host advertised sshd {s.version}"
            produced.add(s.version)
    assert produced == set(allowed.values())   # both OSes really generated sshd fakes
