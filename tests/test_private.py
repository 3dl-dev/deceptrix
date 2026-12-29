"""A person's own logins are studied by the model they host and by local code, and leave no trace here."""
import json
import random
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from identity import private

ROOT = Path(__file__).parent.parent


def invented(seed=1, n=60):
    """A person the bell curve does not describe: a bulk import never used, and a few in daily use."""
    rng = random.Random(seed)
    old = [[None, 20000.0 + rng.random(), 0] for _ in range(n // 2)]
    return old + [[rng.uniform(1, 90), rng.uniform(3000, 9000), rng.randint(40, 400)] for _ in range(n - len(old))]


GROUPS = {"groups": [
    {"what": "imported together, never used", "share": 0.5, "saved_days": [833, 834], "idle_days": None, "uses": [0, 0]},
    {"what": "daily", "share": 0.5, "saved_days": [125, 375], "idle_days": [0.05, 4], "uses": [40, 400]}]}


def test_fakes_come_from_the_kinds_the_model_found():
    made = private.draw(GROUPS["groups"], 400, random.Random(1))
    never = [m for m in made if m[0] is None]
    assert 150 < len(never) < 250 and all(m[2] == 0 for m in never)
    assert all(40 <= m[2] <= 400 and m[0] <= m[1] for m in made if m[0] is not None)


def test_code_does_the_counting_because_the_model_counts_badly():
    wrong = [dict(GROUPS["groups"][0], share=0.9), dict(GROUPS["groups"][1], share=0.05),
             {"what": "made up", "share": 0.05, "saved_days": [1, 2], "idle_days": None, "uses": [0, 0]}]
    logins = invented(3, 80)
    kinds = private.count(wrong, logins)
    assert [(k["what"], k["share"]) for k in kinds] == [("imported together, never used", 0.5), ("daily", 0.5)]
    used = [x for x in logins if x[0] is not None]
    assert kinds[1]["uses"] == [min(x[2] for x in used), max(x[2] for x in used)]


def test_inside_a_kind_fakes_follow_its_shape_not_a_flat_range():
    rng = np.random.default_rng(4)
    logs = rng.multivariate_normal([4, 8.5, 3], np.diag([1, 0.05, 1]), 300)
    logins = [[min(i, s), s, max(1, round(u))] for i, s, u in np.exp(logs).tolist()]
    one = [{"what": "all", "share": 1, "saved_days": [1, 9999], "idle_days": [0, 9999], "uses": [1, 9999]}]
    made = private.draw(private.count(one, logins[::2]), 300, random.Random(1))
    assert private.told_apart(logins[1::2], made) < 0.62


def test_a_login_no_kind_describes_still_counts():
    kinds = private.count([dict(GROUPS["groups"][1])], [[None, 500.0, 0], [5.0, 4000.0, 90]])
    assert sum(k["share"] for k in kinds) == 1 and any(k["idle_days"] is None for k in kinds)


def test_a_login_is_never_used_before_it_was_saved():
    odd = [{"what": "x", "share": 1, "saved_days": [1, 2], "idle_days": [50, 90], "uses": [3, 5]}]
    assert all(idle <= saved for idle, saved, _ in private.draw(odd, 50, random.Random(1)))


def test_the_score_tells_a_good_imitation_from_a_bad_one():
    good = private.told_apart(invented(1, 200), invented(2, 200))
    bad = private.told_apart(invented(1, 200), [[500.0, 600.0, 3 + i % 9] for i in range(200)])
    assert good < 0.62 and bad > 0.95


@pytest.mark.parametrize("answer", ['{"groups": []}', "not json", '{"groups": [{"share": 1}]}'])
def test_a_useless_answer_from_the_model_is_an_error_not_a_guess(answer):
    with pytest.raises(ValueError):
        private.read_answer(answer)


def test_whole_run_writes_nothing_and_shows_results_only_on_its_output(tmp_path):
    model = tmp_path / "model"
    model.write_text(f"#!{sys.executable}\nimport json,sys\nr=json.load(sys.stdin)\nassert '833.' in r['messages'][0]['content']\n"
                     f"print(json.dumps({{'choices':[{{'message':{{'content':{json.dumps(json.dumps(GROUPS))}}}}}]}}))\n")
    model.chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    out = subprocess.run([sys.executable, "-B", "-m", "identity.private"], cwd=home, text=True, capture_output=True,
                         input=json.dumps([{"browser": 1, "logins": invented()}]),
                         env={"PYTHONPATH": f"{ROOT / 'src'}:{Path(np.__file__).parent.parent}", "LOCAL_MODEL": str(model), "HOME": str(home), "PATH": "/usr/bin:/bin"})
    assert out.returncode == 0, out.stderr
    said = json.loads(out.stdout)
    assert len(said["fakes"]) == 100 and [g["share"] for g in said["groups"]] == [0.5, 0.5]
    assert 0.4 < said["told_apart"]["model"] < said["told_apart"]["bell_curve"] <= 1
    assert list(home.iterdir()) == []


def test_a_failure_does_not_repeat_the_data(tmp_path):
    out = subprocess.run([sys.executable, "-B", "-m", "identity.private"], cwd=tmp_path, text=True, capture_output=True,
                         input=json.dumps([{"browser": 1, "logins": invented()}]),
                         env={"PYTHONPATH": f"{ROOT / 'src'}:{Path(np.__file__).parent.parent}", "LOCAL_MODEL": "/bin/false", "PATH": "/usr/bin:/bin"})
    assert out.returncode == 1 and out.stdout == "" and not {"833", "20000"} & set(out.stderr.replace(".", " ").split()) and "Traceback" not in out.stderr
