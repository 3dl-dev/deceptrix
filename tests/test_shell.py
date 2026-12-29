"""The post-access shell: deterministic system facts, a filesystem that remembers, and a
model fall-through that is asked once per command and never contradicts a real write.

These close the internal-touch tells the red team found: a kernel that wobbled between runs,
files that vanished when you reconnected, and a model answer that differed each time."""
import re

from test_generate import DEV

from decoy.phony import request_body
from decoy.shell import respond
from decoy.state import DecoyState
from world.generate import Generator

WORLD = Generator(DEV, b"secret").world(range(6))
H1, H2 = WORLD.hosts[0], WORLD.hosts[1]
USER = next(a.username for a in WORLD.accounts if a.host_id == H1.id and a.username != "root")


def never(facts, command):
    raise AssertionError("the model was asked: " + command)


# --- deterministic system facts (the unstable-uname tell) ---

def test_uname_r_is_one_kernel_for_the_os_stable_across_calls_and_hosts():
    first = respond(WORLD, H1, "root", "uname -r", None)
    assert first == respond(WORLD, H1, "root", "uname -r", None)   # same host, again
    assert first == respond(WORLD, H2, "root", "uname -r", None)   # another host, same OS
    assert re.fullmatch(r"6\.8\.0-\d+-generic\n", first)           # a real noble kernel


def test_uname_a_reads_like_a_real_ubuntu_box():
    out = respond(WORLD, H1, "root", "uname -a", None)
    assert out.startswith(f"Linux {H1.hostname} 6.8.0-")
    assert out.endswith(" x86_64 x86_64 x86_64 GNU/Linux\n")
    assert respond(WORLD, H1, "root", "uname", None) == "Linux\n"
    assert respond(WORLD, H1, "root", "uname -m", None) == "x86_64\n"


def test_a_captured_kernel_is_replayed_over_the_os_default():
    from dataclasses import replace
    host = replace(H1, kernel="6.5.0-9-generic", kernel_build="#9-Ubuntu SMP CUSTOM Jan 2026")
    out = respond(WORLD, host, "root", "uname -a", None)
    assert "6.5.0-9-generic" in out and "#9-Ubuntu SMP CUSTOM Jan 2026" in out
    assert "6.8.0-51" not in out                                     # not the OS fallback
    assert respond(WORLD, host, "root", "uname -r", None) == "6.5.0-9-generic\n"


def test_os_release_and_lsb_release_match_the_collected_os_and_agree_between_hosts():
    out = respond(WORLD, H1, "root", "cat /etc/os-release", never)
    assert 'VERSION_ID="24.04"' in out and "VERSION_CODENAME=noble" in out and "ID=ubuntu" in out
    assert out == respond(WORLD, H2, "root", "cat /etc/os-release", never)
    lsb = respond(WORLD, H1, "root", "cat /etc/lsb-release", never)
    assert "DISTRIB_RELEASE=24.04" in lsb and "DISTRIB_CODENAME=noble" in lsb


def test_id_is_plausible_and_stable():
    assert respond(WORLD, H1, "root", "id", never) == "uid=0(root) gid=0(root) groups=0(root)\n"
    line = respond(WORLD, H1, USER, "id", never)
    assert line.startswith("uid=") and f"({USER})" in line and "27(sudo)" in line
    assert line == respond(WORLD, H1, USER, "id", never)
    assert respond(WORLD, H1, USER, "id -un", never) == USER + "\n"


# --- a filesystem that remembers (the no-persistence tell) ---

def test_a_written_file_survives_into_a_later_session():
    state = DecoyState(WORLD)                                      # one gateway, many sessions
    assert respond(WORLD, H1, USER, "echo canary-42 > /tmp/note", None, state) == ""
    assert respond(WORLD, H1, USER, "cat /tmp/note", None, state) == "canary-42\n"


def test_append_adds_to_the_file():
    state = DecoyState(WORLD)
    respond(WORLD, H1, USER, "echo one > /tmp/n", None, state)
    respond(WORLD, H1, USER, "echo two >> /tmp/n", None, state)
    assert respond(WORLD, H1, USER, "cat /tmp/n", None, state) == "one\ntwo\n"


def test_each_host_keeps_its_own_files():
    state = DecoyState(WORLD)
    respond(WORLD, H1, USER, "echo x > /tmp/here", None, state)
    assert respond(WORLD, H2, "root", "cat /tmp/here", None, state) == \
        "cat: /tmp/here: No such file or directory\n"


def test_cat_of_a_missing_file_is_a_shell_error_not_a_model_guess():
    state = DecoyState(WORLD)
    assert respond(WORLD, H1, USER, "cat /tmp/nope", never, state) == \
        "cat: /tmp/nope: No such file or directory\n"


def test_ls_reflects_what_was_made_and_removed():
    state = DecoyState(WORLD)
    respond(WORLD, H1, USER, "mkdir /tmp/proj", None, state)
    respond(WORLD, H1, USER, "touch /tmp/proj/a.txt", None, state)
    assert "proj" in respond(WORLD, H1, USER, "ls /tmp", None, state).split()
    assert "a.txt" in respond(WORLD, H1, USER, "ls /tmp/proj", None, state).split()
    victim = next(f for f in WORLD.files if f.host_id == H1.id)
    folder, leaf = victim.path.rsplit("/", 1)
    assert leaf in respond(WORLD, H1, USER, f"ls {folder}", None, state).split()
    respond(WORLD, H1, USER, f"rm {victim.path}", None, state)
    assert leaf not in respond(WORLD, H1, USER, f"ls {folder}", None, state).split()


# --- model fall-through: asked once, cached, never stale (the latency tell) ---

def test_the_model_is_asked_once_per_command_then_served_from_cache():
    state = DecoyState(WORLD)
    calls = []

    def model(facts, command):
        calls.append(command)
        return "CONTAINER ID\n"

    assert respond(WORLD, H1, USER, "docker ps", model, state) == "CONTAINER ID\n"
    assert respond(WORLD, H1, USER, "docker ps", model, state) == "CONTAINER ID\n"
    respond(WORLD, H1, USER, "docker images", model, state)
    respond(WORLD, H2, "root", "docker ps", model, state)
    assert calls == ["docker ps", "docker images", "docker ps"]   # cached per host and command


def test_a_written_file_is_read_from_the_overlay_not_a_cached_model_answer():
    state = DecoyState(WORLD)
    world_file = next(f for f in WORLD.files if f.host_id == H1.id).path
    assert respond(WORLD, H1, USER, f"cat {world_file}", lambda f, c: "from model\n", state) \
        == "from model\n"
    respond(WORLD, H1, USER, f"echo fresh > {world_file}", None, state)
    assert respond(WORLD, H1, USER, f"cat {world_file}", never, state) == "fresh\n"


def test_the_model_is_asked_at_temperature_zero():
    assert request_body([{"role": "user", "content": "x"}])["temperature"] == 0
