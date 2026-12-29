"""Signs of use to plant on a laptop, so that its history does not single out the real systems.

Returns file contents; planting them is a separate, deliberate step.
"""
from world.seed import stream


def traces(world, addresses: dict[str, str], laptop: bytes, count: int) -> dict[str, str]:
    rng = stream(laptop, "traces", 0)
    users = {a.id: a.username for a in world.accounts}
    logins = {}
    for e in world.events:
        if e.account_id:
            logins.setdefault(e.host_id, users[e.account_id])
    ssh = {s.host_id for s in world.services if s.name == "sshd"}
    usable = [h for h in world.hosts if h.id in ssh and h.id in logins]
    chosen = rng.sample(usable, min(count, len(usable)))

    config, known, history = [], [], []
    for host in chosen:
        name, user = host.hostname, logins[host.id]
        config.append(f"Host {name}\n    HostName {addresses[host.id]}\n    User {user}\n")
        known.append(f"{name},{addresses[host.id]}")
        for _ in range(rng.randrange(1, 5)):
            history.append(rng.choice([
                f"ssh {name}", f"ssh {name} uptime", f"ssh {name} 'df -h'",
                f"scp notes.txt {name}:", f"ssh {name} journalctl -n 50"]))
    rng.shuffle(history)
    return {".ssh/config": "\n".join(config), "known_hosts.names": "\n".join(known) + "\n",
            ".bash_history": "\n".join(history) + "\n"}
