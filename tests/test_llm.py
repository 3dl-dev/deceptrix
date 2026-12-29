import json
import re

from test_generate import DEV

from hunt.llm import judge


class FakeModel:
    def __init__(self):
        self.calls = 0

    def __call__(self, prompt):
        self.calls += 1
        ids = re.findall(r'"ref": "(\w+)"', prompt)
        return "Here you go:\n" + json.dumps({ref: 10 * n for n, ref in enumerate(ids)})


def test_scores_every_host_without_showing_ids(tmp_path):
    seen = []
    model = FakeModel()

    def spy(prompt):
        seen.append(prompt)
        return model(prompt)

    scores = judge(DEV, spy, tmp_path)
    assert set(scores) == {h.id for h in DEV.hosts}
    assert not any(f'"{h.id}"' in prompt for prompt in seen for h in DEV.hosts)


def test_saved_verdicts_are_reused_so_reruns_match(tmp_path):
    model = FakeModel()
    assert judge(DEV, model, tmp_path) == judge(DEV, model, tmp_path)
    assert model.calls == 1
