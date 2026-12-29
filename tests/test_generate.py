import pytest

from world.check import check
from world.generate import Generator
from world.ingest import build_world


def raw(name, born, **extra):
    day = 86400
    return {
        "hostname": name, "os": "ubuntu-24.04", "created_at": born, "collected_at": born + 300 * day,
        "accounts": [{"username": "root", "created_at": born},
                     {"username": "ana", "created_at": born + 60}],
        "services": [{"name": "sshd", "port": 22, "version": "9.6p1-3", "installed_at": born + day}],
        "files": [{"path": f"/home/ana/{name}/notes-{i}.md", "owner": "ana",
                   "created_at": born + 2 * day, "modified_at": born + 3 * day} for i in range(3)],
        "logins": [{"username": "ana", "at": born + 9 * day}],
        "authorized_keys": [{"username": "ana", "count": 2, "modified_at": born + day}],
    } | extra


DEV = build_world("acme.test", [raw("web-a", 1_700_000_000), raw("relay-b", 1_710_000_000),
                                raw("db", 1_720_000_000)])


@pytest.fixture(scope="module")
def generator():
    return Generator(DEV, b"secret")


def test_a_host_depends_only_on_seed_and_index(generator):
    assert generator.world([7]) == Generator(DEV, b"secret").world([3, 7]).only(7)


def test_another_seed_gives_another_world(generator):
    assert generator.world(range(20)) != Generator(DEV, b"other").world(range(20))


def test_decoys_replay_the_targets_kernel():
    target = build_world("acme.test", [raw("web-a", 1_700_000_000,
                                           kernel="6.8.0-51-generic", kernel_build="#52-Ubuntu x")])
    hosts = Generator(target, b"secret").world(range(50)).hosts
    assert hosts and all(h.kernel == "6.8.0-51-generic" and h.kernel_build == "#52-Ubuntu x"
                         for h in hosts)


def test_a_generated_decoy_reports_the_targets_kernel_through_the_shell():
    # End-to-end: a collected uname survives build_world -> generate -> the shell's `uname`.
    from decoy.shell import respond
    target = build_world("acme.test", [raw("web-a", 1_700_000_000,
                                           kernel="6.11.0-9-generic",
                                           kernel_build="#9-Ubuntu SMP PREEMPT_DYNAMIC x")])
    decoy = Generator(target, b"secret").world([1]).hosts[0]
    out = respond(target, decoy, "root", "uname -a", None)
    assert "6.11.0-9-generic" in out and "#9-Ubuntu SMP PREEMPT_DYNAMIC x" in out
    assert respond(target, decoy, "root", "uname -r", None) == "6.11.0-9-generic\n"


def test_generated_worlds_have_no_contradictions(generator):
    assert check(generator.world(range(500))) == []


def test_hostnames_are_unique_and_never_a_real_one(generator):
    names = [h.hostname for h in generator.world(range(5000)).hosts]
    assert len(set(names)) == len(names)
    assert not {"web-a", "relay-b", "db"} & set(names)


def test_a_fake_keeps_the_file_types_volume_and_home_folders_of_its_template():
    mixed = raw("src", 1_700_000_000)
    mixed["files"] = [{"path": p, "owner": "ana", "created_at": 1_700_100_000,
                       "modified_at": 1_700_200_000}
                      for p in ("/home/ana/code/a.go", "/home/ana/code/b.go", "/home/ana/todo.txt")]
    world = Generator(build_world("acme.test", [mixed]), b"s").world(range(20))
    for host in world.hosts:
        paths = [f.path for f in world.files if f.host_id == host.id]
        assert sorted(p.rsplit(".", 1)[1] for p in paths) == ["go", "go", "txt"]
        assert all(p.startswith("/home/ana/") for p in paths)
        assert len(set(paths)) == len(paths)


def test_fakes_carry_copied_files_as_often_as_their_template():
    copied = raw("src", 1_700_000_000)
    for f in copied["files"]:
        f["modified_at"] = f["created_at"] - 90 * 86400
    world = Generator(build_world("acme.test", [copied]), b"s").world(range(10))
    assert world.files and all(f.modified_at < f.created_at for f in world.files)
    assert check(world) == []


def test_a_folder_shared_across_target_hosts_keeps_its_name():
    def host(name):
        r = raw(name, 1_700_000_000)
        r["files"] = [{"path": p, "owner": "ana", "created_at": 1_700_100_000,
                       "modified_at": 1_700_200_000}
                      for p in ("/home/ana/fleet-setup/a.yaml", f"/home/ana/{name}-only/b.txt")]
        return r

    world = Generator(build_world("acme.test", [host("one"), host("two")]), b"s").world(range(20))
    folders = {f.path.split("/")[3] for f in world.files}
    assert "fleet-setup" in folders
    assert not {"one-only", "two-only"} & folders


def test_windows_fakes_keep_windows_paths_and_name_style():
    win = raw("GAMEBOX", 1_700_000_000, os="windows-11")
    win["accounts"] = [{"username": "ana", "created_at": 1_700_000_000}]
    win["services"] = []
    win["authorized_keys"] = []
    win["logins"] = []
    win["files"] = [{"path": f"C:/Users/ana/Documents/{n}.docx", "owner": "ana",
                     "created_at": 1_700_100_000, "modified_at": 1_700_200_000}
                    for n in ("a", "b")]
    world = Generator(build_world("acme.test", [win]), b"s").world(range(10))
    assert all(f.path.startswith("C:/Users/ana/") and f.path.endswith(".docx")
               for f in world.files)
    assert all(h.hostname == h.hostname.upper() for h in world.hosts)


def test_standard_system_and_profile_folders_keep_their_names():
    r = raw("src", 1_700_000_000)
    r["files"] = [{"path": p, "owner": "ana", "created_at": 1_700_100_000,
                   "modified_at": 1_700_200_000}
                  for p in ("/etc/nginx/site.conf", "/var/www/a.html", "/home/ana/Documents/x.txt")]
    world = Generator(build_world("acme.test", [r]), b"s").world(range(5))
    for folder in ("/etc/nginx/", "/var/www/", "/Documents/"):
        assert sum(folder in f.path for f in world.files) == 5


def _multi_service_target():
    born = 1_700_000_000
    host = raw("web", born)
    host["services"] = [
        {"name": "sshd", "port": 22, "version": "9.6p1-3", "installed_at": born + 86400},
        {"name": "nginx", "port": 80, "version": "1.24.0-1", "installed_at": born + 86400},
        {"name": "smbd", "port": 139, "version": "4.6.2", "installed_at": born + 86400},
        {"name": "smbd", "port": 445, "version": "4.6.2", "installed_at": born + 86400}]
    return build_world("acme.test", [host])


def test_decoys_never_advertise_an_unserviceable_protocol():
    world = Generator(_multi_service_target(), b"s").world(range(300))
    assert not any(s.name == "smbd" for s in world.services)
    assert not any(s.port in (139, 445) for s in world.services)
    assert all(s.name in {"sshd", "nginx"} for s in world.services)


def test_every_decoy_still_offers_the_serviceable_protocols():
    world = Generator(_multi_service_target(), b"s").world(range(50))
    offered = {h.id: set() for h in world.hosts}
    for s in world.services:
        offered[s.host_id].add(s.name)
    assert all("sshd" in names for names in offered.values())
    assert any("nginx" in names for names in offered.values())


def test_dropping_a_service_leaves_hosts_accounts_and_files_untouched(monkeypatch):
    import world.generate as gen
    target = _multi_service_target()
    filtered = Generator(target, b"s").world(range(40))
    monkeypatch.setattr(gen, "SERVICEABLE", frozenset({"sshd", "nginx", "smbd"}))
    full = Generator(target, b"s").world(range(40))
    assert filtered.hosts == full.hosts
    assert filtered.accounts == full.accounts
    assert filtered.files == full.files
    assert filtered.events == full.events
    assert filtered.credentials == full.credentials  # creds point only at sshd, kept either way
    assert any(s.name == "smbd" for s in full.services)
    assert not any(s.name == "smbd" for s in filtered.services)


def test_no_contradictions_after_dropping_services():
    assert check(Generator(_multi_service_target(), b"s").world(range(300))) == []
