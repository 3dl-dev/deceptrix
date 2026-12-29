from world import model as m


def test_json_round_trip(world):
    assert m.from_json(m.to_json(world)) == world
