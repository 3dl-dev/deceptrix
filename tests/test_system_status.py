"""system.status: fixed answers for uptime / df / free, so a model-free decoy does not say
"command not found" for the commands its own planted .bash_history invites. Figures are keyed
to the per-install secret (not the readable host id), differ per host, agree with each other,
look like a real small Ubuntu cloud image, and stay put between visits -- except uptime, which
tracks the clock."""
import math
import re
from datetime import datetime, timedelta, timezone

from test_generate import DEV

from world.generate import Generator
from world.ingest import build_world
from decoy import system

KEY = b"an-install-secret-value"


def _raw(name):
    return {"hostname": name, "os": "ubuntu-24.04",
            "created_at": 1_700_000_000, "collected_at": 1_766_000_000,
            "accounts": [{"username": "root", "created_at": 1_700_000_000},
                         {"username": "ana", "created_at": 1_700_000_050}],
            "services": [{"name": "sshd", "port": 22, "version": "9.6", "installed_at": 1_700_000_000}],
            "files": [], "logins": [], "authorized_keys": []}


W = build_world("acme.test", [_raw("alpha"), _raw("bravo")])
H1, H2 = W.hosts
NOW = datetime(2026, 12, 26, 14, 32, 1, tzinfo=timezone.utc)


def _row(out, label):
    return next(l for l in out.splitlines() if l.startswith(label)).split()


# --- dispatch ---

def test_an_unrelated_command_is_not_handled():
    assert system.status(W, H1, ["whoami"], KEY) is None
    assert system.status(W, H1, [], KEY) is None
    assert system.status(W, H1, ["uptime", "-x"], KEY) is None  # unknown flag falls through


# --- keyed, not derivable from the host id ---

def test_figures_depend_on_the_install_key_not_just_the_host():
    one = system.status(W, H1, ["free"], b"key-one")
    two = system.status(W, H1, ["free"], b"key-two")
    assert one != two
    assert system.status(W, H1, ["df"], b"key-one") != system.status(W, H1, ["df"], b"key-two")
    assert one == system.status(W, H1, ["free"], b"key-one")     # same key+host is stable


# --- uptime ---

def test_uptime_tracks_the_clock_while_load_stays_put():
    a = system.status(W, H1, ["uptime"], KEY, now=NOW)
    b = system.status(W, H1, ["uptime"], KEY, now=NOW + timedelta(hours=3))
    assert a.endswith("\n") and "load average:" in a and " up " in a
    assert a != b
    assert a.split("load average:")[1] == b.split("load average:")[1]
    assert a == system.status(W, H1, ["uptime"], KEY, now=NOW)
    assert NOW.strftime("%H:%M:%S") in a


def test_uptime_differs_between_hosts():
    assert system.status(W, H1, ["uptime"], KEY, now=NOW) != \
        system.status(W, H2, ["uptime"], KEY, now=NOW)


def test_uptime_load_average_is_three_two_decimal_numbers():
    tail = system.status(W, H1, ["uptime"], KEY, now=NOW).split("load average:")[1].strip()
    parts = [p.strip() for p in tail.split(",")]
    assert len(parts) == 3 and all(re.fullmatch(r"\d+\.\d\d", p) for p in parts)


# --- df ---

def test_df_uses_the_ubuntu_cloud_image_layout():
    blk = system.status(W, H1, ["df"], KEY)
    assert blk.splitlines()[0].split() == ["Filesystem", "1K-blocks", "Used", "Available",
                                           "Use%", "Mounted", "on"]
    mounts = {l.split()[-1] for l in blk.splitlines()[1:]}
    assert {"/", "/dev/shm", "/run", "/run/lock", "/boot", "/boot/efi",
            "/sys/firmware/efi/efivars"} <= mounts
    assert any(l.startswith("/dev/sda1 ") for l in blk.splitlines())   # root is sda1, not vda
    assert blk == system.status(W, H1, ["df"], KEY)                    # stable between visits


def test_df_human_and_blocks_describe_the_same_root():
    blk = _row(system.status(W, H1, ["df"], KEY), "/dev/sda1")
    hum = _row(system.status(W, H1, ["df", "-h"], KEY), "/dev/sda1")
    assert hum[-1] == "/" and blk[-1] == "/"
    assert abs(_from_human(hum[1]) - int(blk[1]) * 1024) < int(blk[1]) * 1024 * 0.1


def test_df_use_percent_is_ceiling_of_used_over_used_plus_avail():
    _, total, used, avail, usep, _m = _row(system.status(W, H1, ["df"], KEY), "/dev/sda1")
    assert int(usep.rstrip("%")) == math.ceil(int(used) * 100 / (int(used) + int(avail)))


def test_df_root_total_is_not_a_round_number():
    total = int(_row(system.status(W, H1, ["df"], KEY), "/dev/sda1")[1])  # 1K-blocks
    assert total % (1024 * 1024) != 0            # a formatted fs is never an exact round GiB


def test_df_differs_between_hosts():
    assert system.status(W, H1, ["df"], KEY) != system.status(W, H2, ["df"], KEY)


# --- free ---

def test_free_columns_overlap_and_are_stable():
    kib = system.status(W, H1, ["free"], KEY)
    assert kib.splitlines()[0].split() == ["total", "used", "free", "shared",
                                           "buff/cache", "available"]
    _, total, used, free, _shared, buff, avail = _row(kib, "Mem:")
    # procps columns overlap: used+free+buff/cache sums to MORE than the total (exact sum = tell)
    assert int(used) + int(free) + int(buff) > int(total)
    assert int(avail) <= int(total)
    assert kib == system.status(W, H1, ["free"], KEY)


def test_free_memory_total_is_not_a_round_power_of_two():
    mib = int(_row(system.status(W, H1, ["free", "-m"], KEY), "Mem:")[1])
    assert mib not in (1024, 2048, 4096, 8192, 16384)   # the kernel keeps some back


def test_free_has_no_swap_like_the_cloud_image():
    assert _row(system.status(W, H1, ["free"], KEY), "Swap:")[1:] == ["0", "0", "0"]


def test_free_units_are_consistent():
    kib = _row(system.status(W, H1, ["free"], KEY), "Mem:")
    mib = _row(system.status(W, H1, ["free", "-m"], KEY), "Mem:")
    assert abs(int(kib[1]) - int(mib[1]) * 1024) < 1024
    assert _row(system.status(W, H1, ["free", "-h"], KEY), "Mem:")[1].endswith(("Gi", "Mi", "B"))


def test_free_and_df_agree_on_the_ram_size():
    mem_mib = int(_row(system.status(W, H1, ["free", "-m"], KEY), "Mem:")[1])
    shm = next(l for l in system.status(W, H1, ["df"], KEY).splitlines()
               if l.endswith(" /dev/shm")).split()
    assert abs(int(shm[1]) - mem_mib * 1024 // 2) < 4096     # /dev/shm is half of RAM


def _from_human(s):
    mult = {"K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}[s[-1]]
    return int(float(s[:-1]) * mult)


# Copied from a real server of the lab (Ubuntu 24.04 cloud image, coreutils 9.4, procps 4).
REAL_DF = """\
Filesystem      Size  Used Avail Use% Mounted on
tmpfs           145M  4.1M  141M   3% /run
/dev/sda16      881M  117M  703M  15% /boot
"""
REAL_FREE = """\
               total        used        free      shared  buff/cache   available
Mem:            1444         355         712          16         559        1089
Swap:              0           0           0
"""


def test_columns_stand_where_the_real_commands_put_them():
    from decoy import system
    header, *rows = [line for line in REAL_DF.splitlines()]
    cells = [["Filesystem", "Size", "Used", "Avail", "Use%", "Mounted on"], *(r.split() for r in rows)]
    assert system._render(cells[0], cells[1:]) == REAL_DF
    world = Generator(DEV, b"secret").world(range(1000, 1003))
    ours = system.status(world, world.hosts[0], ["free", "-m"], b"k").splitlines()
    assert ours[0] == REAL_FREE.splitlines()[0]
    assert [len(x) for x in ours] == [len(x) for x in REAL_FREE.splitlines()]


def test_the_first_user_is_number_1000_and_only_that_one_is_an_administrator():
    from decoy.shell import respond
    from world.model import Account
    from dataclasses import replace
    world = Generator(DEV, b"secret").world(range(1000, 1001))
    host = world.hosts[0]
    when = host.created_at
    world = replace(world, accounts=[
        Account(f"{host.id}-a{n}", name, when, None, host.id)
        for n, name in enumerate(["root", "labadmin", "jortiz"])])
    assert respond(world, host, "labadmin", "id", None) == (
        "uid=1000(labadmin) gid=1000(labadmin) groups=1000(labadmin),4(adm),24(cdrom),27(sudo),"
        "30(dip),105(lxd)\n")
    assert respond(world, host, "jortiz", "id", None) == (
        "uid=1001(jortiz) gid=1001(jortiz) groups=1001(jortiz)\n")
    from decoy import system
    assert "/run/user/1000" in system.status(world, host, ["df"], b"k")


def test_free_rounds_as_the_real_command_does():
    from decoy.system import _free_human
    mib = 1024
    assert [_free_human(n * mib) for n in (1444, 355, 712, 16, 1089, 0)] == [
        "1.4Gi", "355Mi", "712Mi", "16Mi", "1.1Gi", "0B"]


def test_free_in_kilobytes_is_not_all_whole_megabytes():
    world = build_world("corp.test", [_raw("a"), _raw("b"), _raw("c")])
    for host in world.hosts:
        figures = [int(x) for x in system.status(world, host, ["free"], KEY).splitlines()[1].split()[1:]]
        megabytes = [int(x) for x in system.status(world, host, ["free", "-m"], KEY).splitlines()[1].split()[1:]]
        assert [x // 1024 for x in figures] == megabytes
        assert sum(x % 1024 == 0 for x in figures) <= 1
