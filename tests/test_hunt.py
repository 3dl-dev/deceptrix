from test_generate import DEV, raw

from hunt.features import features
from hunt.simple import rarity
from hunt.classifier import classify
from world.generate import Generator
from world.ingest import build_world


def test_features_exist_for_every_host():
    assert set(features(DEV)) == {h.id for h in DEV.hosts}


def test_rarity_scores_the_odd_host_out_as_least_fake():
    odd = raw("zzz", 1_500_000_000, os="debian-12", services=[
        {"name": "strfry", "port": 7777, "version": "1", "installed_at": 1_500_000_100}])
    world = build_world("acme.test", [raw(f"web-{i}", 1_700_000_000) for i in range(9)] + [odd])
    scores = rarity(world)
    assert min(scores, key=scores.get) == "h10"


def test_classifier_learns_a_tell_that_marks_every_fake():
    reals = build_world("acme.test", [raw(f"r{i}", 1_700_000_000, os="debian-12") for i in range(5)])
    fakes = Generator(DEV, b"attacker").world(range(50))
    scores = classify(reals, train_real=reals, train_fake=fakes)
    fake_scores = classify(fakes, train_real=reals, train_fake=fakes)
    assert max(scores.values()) < min(fake_scores.values())
