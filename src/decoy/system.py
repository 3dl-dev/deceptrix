"""Deterministic system facts a shell prints -- uname, /etc/os-release, /etc/lsb-release, id.

These used to go to the model, which invented a different kernel each run: a shared tell,
since two decoys of the same OS would disagree about a number that is fixed in reality. Here
they are derived from the host's own recorded OS, so every decoy of one OS agrees, and a
given host answers the same across sessions. When the target's real `uname` was collected it
is replayed verbatim onto the decoys; otherwise we fall back to a current stable build for the
release, uniform per OS.
"""
import hashlib
import hmac
import math
from datetime import datetime, timezone

# Keyed by Ubuntu VERSION_ID. release/build are a real, self-consistent stock kernel for each.
RELEASES = {
    "24.04": ("noble", "Noble Numbat", "6.8.0-51-generic",
              "#52-Ubuntu SMP PREEMPT_DYNAMIC Thu Dec  5 13:09:44 UTC 2024"),
    "22.04": ("jammy", "Jammy Jellyfish", "5.15.0-130-generic",
              "#140-Ubuntu SMP Wed Dec  4 22:02:03 UTC 2024"),
    "20.04": ("focal", "Focal Fossa", "5.4.0-205-generic",
              "#225-Ubuntu SMP Fri Jan 10 22:23:35 UTC 2025"),
}
_DEFAULT = RELEASES["24.04"]


def _parts(host):
    """(version_id, codename, version_name, release, build) for this host's OS."""
    version = host.os.split("-", 1)[1] if "-" in host.os else host.os
    codename, name, release, build = RELEASES.get(version, _DEFAULT)
    return version, codename, name, release, build


# uname field letters in the fixed order uname prints them, mapped to their value.
def _uname_fields(host):
    _, _, _, release, build = _parts(host)
    # Replay the target's real kernel when it was collected; else the OS-default stock build.
    release = host.kernel or release
    build = host.kernel_build or build
    return [("s", "Linux"), ("n", host.hostname), ("r", release), ("v", build),
            ("m", "x86_64"), ("p", "x86_64"), ("i", "x86_64"), ("o", "GNU/Linux")]


def uname(host, args) -> str:
    letters = set()
    for arg in args:
        letters.update(arg.lstrip("-"))
    if "a" in letters:
        letters = {"s", "n", "r", "v", "m", "p", "i", "o"}
    elif not letters:
        letters = {"s"}
    return " ".join(value for letter, value in _uname_fields(host) if letter in letters) + "\n"


def os_release(host) -> str:
    version, codename, name, _, _ = _parts(host)
    pretty = f"Ubuntu {version} LTS"
    return (
        f'PRETTY_NAME="{pretty}"\n'
        f'NAME="Ubuntu"\n'
        f'VERSION_ID="{version}"\n'
        f'VERSION="{version} LTS ({name})"\n'
        f'VERSION_CODENAME={codename}\n'
        f'ID=ubuntu\n'
        f'ID_LIKE=debian\n'
        f'HOME_URL="https://www.ubuntu.com/"\n'
        f'SUPPORT_URL="https://help.ubuntu.com/"\n'
        f'BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\n'
        f'PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"\n'
        f'UBUNTU_CODENAME={codename}\n'
        f'LOGO=ubuntu-logo\n')


def lsb_release(host) -> str:
    version, codename, _, _, _ = _parts(host)
    return (f"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={version}\nDISTRIB_CODENAME={codename}\n"
            f'DISTRIB_DESCRIPTION="Ubuntu {version} LTS"\n')


def _uid(world, host, user) -> int:
    """Numbers are given in the order the accounts were made, from 1000."""
    if user == "root":
        return 0
    people = [a.username for a in world.accounts if a.host_id == host.id and a.username != "root"]
    return 1000 + (people.index(user) if user in people else len(people))


# What the first user of an Ubuntu 24.04 cloud image is in. Later users are in their own group only.
_SUDO_GROUPS = "4(adm),24(cdrom),27(sudo),30(dip),105(lxd)"


def id_line(world, host, user, args) -> str:
    uid = _uid(world, host, user)
    flags = "".join(arg.lstrip("-") for arg in args)
    if "u" in flags:
        return (user if "n" in flags else str(uid)) + "\n"
    if "g" in flags:
        return (user if "n" in flags else str(uid)) + "\n"
    if user == "root":
        return "uid=0(root) gid=0(root) groups=0(root)\n"
    return (f"uid={uid}({user}) gid={uid}({user}) groups={uid}({user})"
            f"{',' + _SUDO_GROUPS if uid == 1000 else ''}\n")


# --- status commands: uptime, df, free ---------------------------------------
# A model-free decoy would answer "command not found" to these, yet its own planted
# .bash_history runs them. The figures are a deterministic function of the per-install key
# and the host: they differ between hosts and between installs, cannot be precomputed from
# the (sequential, attacker-readable) host id, agree with each other, and stay put between
# visits -- except uptime, a function of the clock. Route this BEFORE any answer cache in the
# shell, or uptime would freeze. The shape follows a real small Ubuntu cloud image (sda1 root,
# sda15/sda16 for boot, efivarfs, no swap, a kernel-reserved non-round MemTotal, and free
# columns that overlap so they sum to more than the total, as procps reports).

def _int(key: bytes, host, tag: str, mod: int) -> int:
    digest = hmac.new(key, f"{tag}:{host.id}".encode(), hashlib.sha256).digest()
    return int.from_bytes(digest[:8], "big") % mod


_MEM_MIB = (1024, 2048, 4096, 8192)         # nominal RAM of a small Ubuntu server
_DISK_GIB = (10, 20, 40, 80)
_BOOT_KIB = 902144                          # /dev/sda16 /boot, fixed by the cloud image
_EFI_KIB = 107520                           # /dev/sda15 /boot/efi, fixed by the cloud image


def _memory(key, host) -> dict:
    """Per-host memory in MiB, shaped like procps `free`: the kernel keeps some back so the
    total is not a round power of two, and used+free+buff/cache overlap and sum to MORE than
    the total (making an exact-sum a tell), as on a real machine."""
    nominal = _MEM_MIB[_int(key, host, "mem", len(_MEM_MIB))]
    total = nominal - (40 + nominal * (18 + _int(key, host, "mem-reserve", 12)) // 1000)
    free = total * (44 + _int(key, host, "mem-free", 12)) // 100        # ~44-55%
    buff = total * (30 + _int(key, host, "mem-buff", 14)) // 100        # ~30-43%
    used = total * (18 + _int(key, host, "mem-used", 12)) // 100        # ~18-29% (overlaps)
    return {"total": total, "used": used, "free": free,
            "shared": max(1, total * _int(key, host, "mem-shared", 3) // 100),
            "buffcache": buff, "available": min(total, free + buff * 2 // 3),
            "swap_total": 0, "swap_used": 0, "swap_free": 0}            # cloud image: no swap


def _human1024(kib: int) -> str:
    """KiB as coreutils df -h / free -h print it: 1024-based and rounded UP, one decimal below
    ten (8.008G -> 8.1G, 2.0001G -> 2.1G), integer at ten and above."""
    if kib == 0:
        return "0"
    value, unit = float(kib), "K"
    for nxt in ("M", "G", "T", "P"):
        if value < 1024:
            break
        value, unit = value / 1024, nxt
    if value < 10:
        return f"{math.ceil(value * 10) / 10:.1f}{unit}"
    return f"{math.ceil(value)}{unit}"


def _render(header, rows) -> str:
    table = [header, *rows]
    least = [14, 5, 5, 5, 4, 0]         # df's own smallest column widths
    widths = [max(least[i], *(len(str(r[i])) for r in table)) for i in range(len(header))]
    out = []
    for r in table:
        cells = [(str(v).ljust(widths[i]) if i in (0, len(r) - 1) else str(v).rjust(widths[i]))
                 for i, v in enumerate(r)]
        out.append(" ".join(cells).rstrip())
    return "\n".join(out) + "\n"


def _disk(key, host):
    gib = _DISK_GIB[_int(key, host, "disk", len(_DISK_GIB))]
    # A formatted ext4 fs reports a bit under the raw partition, and not a round number.
    total = gib * 1024 * 1024 - (35_000 + _int(key, host, "disk-fs", 90_000))   # KiB
    used = total * (15 + _int(key, host, "disk-used", 40)) // 100
    reserved = total * 5 // 100                                                 # ext4 root reserve
    return total, used, total - used - reserved


def _usepct(used, avail):
    return math.ceil(used * 100 / (used + avail)) if used + avail else 0


def _primary_user(world, host) -> str:
    names = [a.username for a in world.accounts if a.host_id == host.id]
    return next((n for n in names if n != "root"), "root")


def _filesystems(key, world, host):
    """(device, total_kib, used_kib, avail_kib, mount) in the Ubuntu cloud image's layout."""
    mem_kib = _memory(key, host)["total"] * 1024
    run = mem_kib * (9 + _int(key, host, "run-pct", 3)) // 100          # tmpfs /run ~= 10% RAM
    shm = mem_kib // 2                                                  # tmpfs /dev/shm = 50% RAM
    root_total, root_used, root_avail = _disk(key, host)
    uid = _uid(world, host, _primary_user(world, host))
    efi_used = 5_000 + _int(key, host, "efi", 2_000)
    efivar_used = 18 + _int(key, host, "efivars", 8)
    boot_total = _BOOT_KIB
    boot_used = 90_000 + _int(key, host, "boot", 320_000)
    boot_reserve = boot_total * 5 // 100

    def fs(dev, total, used, mount, reserve=0):
        return (dev, total, used, total - used - reserve, mount)

    return [
        fs("tmpfs", run, 1024 + _int(key, host, "run-used", 5120), "/run"),
        fs("efivarfs", 256, efivar_used, "/sys/firmware/efi/efivars", reserve=4),
        ("/dev/sda1", root_total, root_used, root_avail, "/"),   # _disk already took the reserve
        fs("tmpfs", shm, _int(key, host, "shm-used", 2048), "/dev/shm"),
        fs("tmpfs", 5120, 0, "/run/lock"),
        fs("/dev/sda16", boot_total, boot_used, "/boot", reserve=boot_reserve),
        fs("/dev/sda15", _EFI_KIB, efi_used, "/boot/efi"),
        fs("tmpfs", run, 12, f"/run/user/{uid}"),
    ]


def _df(key, world, host, human: bool) -> str:
    size = _human1024 if human else str
    header = (["Filesystem", "Size", "Used", "Avail", "Use%", "Mounted on"] if human else
              ["Filesystem", "1K-blocks", "Used", "Available", "Use%", "Mounted on"])
    rows = [[dev, size(tot), size(use), size(av), f"{_usepct(use, av)}%", mnt]
            for dev, tot, use, av, mnt in _filesystems(key, world, host)]
    return _render(header, rows)


def _free_human(kib: int) -> str:
    """As free -h writes it: to the nearest tenth below 10, cut to a whole number above."""
    if not kib:
        return "0B"
    value, unit = float(kib), "Ki"
    for larger in ("Mi", "Gi", "Ti"):
        if value < 1024:
            break
        value, unit = value / 1024, larger
    return f"{value:.1f}{unit}" if round(value, 1) < 10 else f"{int(value)}{unit}"


def _free(key, host, args) -> str:
    flags = "".join(a[1:] for a in args if a.startswith("-"))
    m = _memory(key, host)

    def cell(name):
        kib = m[name] and m[name] * 1024 + _int(key, host, f"kib-{name}", 1024)
        if "h" in flags:
            return _free_human(kib)
        return str(kib // 1024 ** 2 if "g" in flags else kib // 1024 if "m" in flags else
                   kib * 1024 if "b" in flags else kib)

    cols = ["total", "used", "free", "shared", "buff/cache", "available"]
    mem = [cell(k) for k in ("total", "used", "free", "shared", "buffcache", "available")]
    swap = [cell(k) for k in ("swap_total", "swap_used", "swap_free")]
    w = max(12, max(len(x) for x in mem + cols) + 1)
    return "".join(label.ljust(8) + "".join(v.rjust(w) for v in values) + "\n"
                   for label, values in (("", cols), ("Mem:", mem), ("Swap:", swap)))


def _uptime_duration(seconds: int) -> str:
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days} day{'s' if days != 1 else ''},  {hours}:{minutes:02d}"
    if hours:
        return f"{hours}:{minutes:02d}"
    return f"{minutes} min"


def _uptime(key, world, host, now) -> str:
    # Anchor the boot time to the collection moment so uptime grows as real time passes.
    offset = 3600 + _int(key, host, "uptime", 75 * 86400)          # ~1 hour .. 75 days
    seconds = max(61, int((now - world.as_of).total_seconds()) + offset)
    users = 1 + _int(key, host, "users", 2)
    # The three windows (1/5/15 min) track each other on a real box, so vary mildly about a base.
    base = _int(key, host, "load", 50) / 100                       # 0.00 .. 0.49
    load = [max(0.0, base + (_int(key, host, f"load{i}", 15) - 7) / 100) for i in range(3)]
    return (f" {now.strftime('%H:%M:%S')} up {_uptime_duration(seconds)},  "
            f"{users} user{'s' if users != 1 else ''},  "
            f"load average: {load[0]:.2f}, {load[1]:.2f}, {load[2]:.2f}\n")


def status(world, host, words, key, now=None):
    """Answer uptime / df / free from the per-install key, or None to let the shell handle it."""
    if not words:
        return None
    name, args = words[0], words[1:]
    if name == "uptime" and not args:
        return _uptime(key, world, host, now or datetime.now(timezone.utc))
    if name == "df" and not any(a in ("-i", "--inodes") for a in args):
        return _df(key, world, host, human=any("h" in a for a in args if a.startswith("-")))
    if name == "free":
        return _free(key, host, args)
    return None
