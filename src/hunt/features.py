"""What a hunter can read about each host."""
import posixpath
import re
from collections import defaultdict

from world.model import World


def features(world: World) -> dict[str, dict]:
    """host id -> {feature: value}. Strings are categories, numbers are measurements."""
    grouped = defaultdict(lambda: defaultdict(list))
    for kind in ("services", "accounts", "files", "events"):
        for item in getattr(world, kind):
            grouped[item.host_id][kind].append(item)
    keys = defaultdict(int)
    service_host = {s.id: s.host_id for s in world.services}
    for c in world.credentials:
        keys[service_host[c.service_id]] += 1

    out = {}
    for h in world.hosts:
        own = grouped[h.id]
        services, files, accounts = own["services"], own["files"], own["accounts"]
        name = h.hostname.lower()
        f = {
            "os": h.os,
            "born": h.created_at.date().isoformat(),
            "name_shape": re.sub(r"[a-z]+", "a", re.sub(r"\d+", "9", name)),
            "name_length": len(name),
            "users": ",".join(sorted(a.username for a in accounts)),
            "services": ",".join(sorted(f"{s.name}:{s.port}" for s in services)),
            "versions": ",".join(sorted(f"{s.name}={s.version}" for s in services)),
            "extensions": ",".join(sorted({posixpath.splitext(x.path)[1] for x in files})),
            "top_dirs": ",".join(sorted({"/".join(x.path.split("/")[1:3]) for x in files
                                         if x.path.count("/") > 2})),
            "n_services": len(services),
            "n_accounts": len(accounts),
            "n_files": len(files),
            "n_logins": len(own["events"]),
            "n_keys": keys[h.id],
            "copied_share": sum(x.modified_at < x.created_at for x in files) / (len(files) or 1),
            "span_days": max(((x.modified_at - h.created_at).days for x in files), default=0),
        }
        out[h.id] = f
    return out
