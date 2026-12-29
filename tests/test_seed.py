from world.seed import stream


def test_same_inputs_give_the_same_stream_across_processes():
    # Pinned: a change here silently changes every deployed world.
    assert stream(b"k", "host", 1).random() == 0.30726129747610864


def test_seed_kind_and_index_all_change_the_stream():
    base = stream(b"k", "host", 1).random()
    for other in (stream(b"j", "host", 1), stream(b"k", "file", 1), stream(b"k", "host", 2)):
        assert other.random() != base
