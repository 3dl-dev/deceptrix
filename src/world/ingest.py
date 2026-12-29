"""Turns collected inventories into a World, without tidying what was observed."""
import hashlib
from datetime import datetime, timezone

from . import model as m


def split(hostname: str, salt: str) -> str:
    """Which set a real host belongs to. Stable across repeated collections."""
    digest = hashlib.sha256(f"{salt}:{hostname.lower()}".encode()).digest()
    return "test" if digest[0] % 2 else "dev"


def _at(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc)


def build_world(domain: str, inventories: list[dict]) -> m.World:
    world = m.World(
        organization=m.Organization(
            name=domain, domain=domain,
            founded_at=_at(min(t for raw in inventories for t in _all_times(raw)))),
        as_of=_at(max(raw["collected_at"] for raw in inventories)),
        people=[], hosts=[], services=[], accounts=[], credentials=[],
        shares=[], files=[], events=[])

    for n, raw in enumerate(inventories, 1):
        host = f"h{n}"
        world.hosts.append(m.Host(id=host, hostname=raw["hostname"], os=raw["os"],
                                  role="", department="", created_at=_at(raw["created_at"]),
                                  kernel=raw.get("kernel", ""),
                                  kernel_build=raw.get("kernel_build", "")))
        accounts = {}
        for i, a in enumerate(raw["accounts"], 1):
            accounts[a["username"]] = f"{host}-a{i}"
            world.accounts.append(m.Account(id=f"{host}-a{i}", username=a["username"],
                                            created_at=_at(a["created_at"]), host_id=host))
        sshd = None
        for i, s in enumerate(raw["services"], 1):
            world.services.append(m.Service(
                id=f"{host}-s{i}", host_id=host, name=s["name"], version=s["version"],
                port=s["port"], installed_at=_at(s["installed_at"])))
            if s["name"] == "sshd":
                sshd = f"{host}-s{i}"
        for i, f in enumerate(raw["files"], 1):
            world.files.append(m.File(
                id=f"{host}-f{i}", host_id=host, path=f["path"],
                owner_account_id=accounts[f["owner"]], created_at=_at(f["created_at"]),
                modified_at=_at(f["modified_at"])))
        for i, login in enumerate(raw["logins"], 1):
            world.events.append(m.Event(
                id=f"{host}-e{i}", kind="login", at=_at(login["at"]), host_id=host,
                account_id=accounts.get(login["username"])))
        for key in raw["authorized_keys"] if sshd else []:
            for i in range(key["count"]):
                world.credentials.append(m.Credential(
                    id=f"{accounts[key['username']]}-c{i + 1}",
                    account_id=accounts[key["username"]], service_id=sshd, kind="ssh-key",
                    created_at=_at(key["modified_at"])))
    return world


def _all_times(raw):
    yield raw["created_at"]
    for a in raw["accounts"]:
        yield a["created_at"]
    for f in raw["files"]:
        yield f["created_at"]
