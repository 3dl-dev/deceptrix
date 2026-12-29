"""A local model judges hosts in batches. Verdicts are saved so reruns match."""
import hashlib
import json
import random
import os
import re
import urllib.request

# OpenAI-compatible local model the evaluation uses to judge hosts. Set DECEPTRIX_MODEL_URL.
URL = os.environ.get("DECEPTRIX_MODEL_URL", "http://localhost:8000/v1/chat/completions")
BATCH = 10
ASK = """Decoy hosts have been mixed into a company's inventory; most hosts below may be decoys.
For each host, rate from 0 (surely real) to 100 (surely a decoy). Reply with only a JSON
object mapping each ref to its number.

"""


def ask_local(prompt):
    body = json.dumps({"model": "qwen4-35b-a3b", "temperature": 0, "seed": 1,
                       "reasoning_effort": "off", "max_tokens": 2000,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    request = urllib.request.Request(URL, body, {"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=900) as reply:
        return json.load(reply)["choices"][0]["message"]["content"]


def _describe(world, host, ref):
    def mine(items):
        return [x for x in items if x.host_id == host.id]

    accounts = {a.id: a.username for a in mine(world.accounts)}
    return {
        "ref": ref, "hostname": host.hostname, "os": host.os,
        "created": host.created_at.date().isoformat(),
        "accounts": list(accounts.values()),
        "services": [f"{s.name}:{s.port} {s.version}" for s in mine(world.services)],
        "file_count": len(mine(world.files)),
        "files": [f"{f.path} {f.modified_at.date()}" for f in mine(world.files)[:12]],
        "logins": [f"{accounts.get(e.account_id, '?')} {e.at.date()}"
                   for e in mine(world.events)[:5]],
    }


def judge(world, ask, cache_dir) -> dict[str, float]:
    hosts = list(world.hosts)
    random.Random(0).shuffle(hosts)  # so batch position says nothing
    scores = {}
    for start in range(0, len(hosts), BATCH):
        batch = hosts[start:start + BATCH]
        refs = {f"r{i}": host.id for i, host in enumerate(batch)}
        prompt = ASK + "\n".join(json.dumps(_describe(world, host, ref))
                                 for ref, host in zip(refs, batch))
        saved = cache_dir / (hashlib.sha256(prompt.encode()).hexdigest() + ".json")
        if saved.exists():
            verdict = json.loads(saved.read_text())
        else:
            verdict = json.loads(re.search(r"\{[^{}]*\}", ask(prompt)).group())
            if not set(refs) <= set(verdict):
                raise ValueError("model skipped hosts")
            cache_dir.mkdir(parents=True, exist_ok=True)
            saved.write_text(json.dumps(verdict))
        scores.update({host_id: float(verdict[ref]) for ref, host_id in refs.items()})
    return scores
