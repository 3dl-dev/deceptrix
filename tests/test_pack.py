import os

from test_generate import DEV

from decoy.pack import plant
from decoy.traces import traces
from world.generate import Generator

WORLD = Generator(DEV, b"secret").world(range(30))
ADDRESSES = {h.id: f"10.20.0.{i + 1}" for i, h in enumerate(WORLD.hosts)}
FILES = traces(WORLD, ADDRESSES, b"laptop", count=3)


def test_planting_keeps_what_the_user_already_had(tmp_path):
    (tmp_path / ".bash_history").write_text("git status\n")
    plant(FILES, tmp_path)
    history = (tmp_path / ".bash_history").read_text()
    assert history.endswith("git status\n")  # the user's latest commands stay latest
    assert FILES[".bash_history"] in history


def test_planting_twice_adds_nothing_and_records_what_to_undo(tmp_path):
    first = plant(FILES, tmp_path)
    before = (tmp_path / ".ssh/config").read_text()
    assert plant(FILES, tmp_path, first) == first
    assert (tmp_path / ".ssh/config").read_text() == before


def test_new_files_are_private(tmp_path):
    plant(FILES, tmp_path)
    assert os.stat(tmp_path / ".ssh/config").st_mode & 0o077 == 0


def test_the_users_own_ssh_settings_still_win(tmp_path):
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh/config").write_text("Host real\n    User me\n")
    plant(FILES, tmp_path)
    assert (tmp_path / ".ssh/config").read_text().startswith("Host real\n")
