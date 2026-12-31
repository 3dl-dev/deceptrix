"""Wrong passwords on a fake count against whoever sent them (package 1.1, founder's answer Q1). Before this,
three guesses from anywhere cut off the employee the fake is named after."""
import pytest

from identity.controller import Controller
from identity.serve import build, reapply_cuts
from identity.signin import Login, SignIn
from identity.sites import Site

REAL = Login("mail.lab", "ana", "right horse", "ANA-PC")
BEN = Login("mail.lab", "ben", "battery", "BEN-PC")
FAKES = [Login(f"reports{i}.lab", "ana", f"never used {i}", "ANA-PC") for i in range(3)]
THIEF = "203.0.113.7"


class Rig:
    def __init__(self, **more):
        self.touches, self.isolated, self.blocked, self.cuts = [], [], [], []
        where = {"10.0.0.6": "BEN-PC", "10.0.0.5": "ANA-PC"}
        self.s = SignIn([REAL, BEN], FAKES, self.touches.append, self.isolated.append,
                        cut_log=lambda e: self.cuts.append(e["target"]), block=self.blocked.append,
                        laptop_at=where.get, **more)

    def guess(self, source, times=3, fake=FAKES[0]):
        for i in range(times):
            assert self.s.sign_in(fake.service, fake.user, f"guess{i}", source) is None


def test_guessing_from_an_unknown_address_blocks_it_and_leaves_the_employee_alone():
    r = Rig()
    session = r.s.sign_in("mail.lab", "ana", "right horse", "10.0.0.5")
    r.guess(THIEF)
    assert r.blocked == [THIEF] and r.isolated == [] and r.cuts == [{"source": THIEF}]
    assert r.s.valid("mail.lab", session, "10.0.0.5") == "ana"
    assert r.s.sign_in("mail.lab", "ana", "right horse", "10.0.0.5")


def test_guessing_from_one_of_our_laptops_isolates_that_laptop_only():
    r = Rig()
    r.guess("10.0.0.6")
    assert r.isolated == ["BEN-PC"] and r.blocked == [] and r.cuts == [{"laptop": "BEN-PC"}]
    assert r.s.sign_in("mail.lab", "ana", "right horse", "10.0.0.5")


def test_guesses_on_different_fakes_add_up_for_one_source():
    r = Rig()
    for f in FAKES:
        r.guess(THIEF, 1, f)
    assert r.blocked == [THIEF]


def test_guesses_from_different_sources_do_not_add_up():
    r = Rig()
    for n in range(6):
        r.guess(f"203.0.113.{n}", 1)
    assert r.blocked == [] and r.isolated == []


def test_a_blocked_source_is_refused_even_with_a_real_login():
    r = Rig()
    session = r.s.sign_in("mail.lab", "ana", "right horse", THIEF)
    r.guess(THIEF)
    assert r.s.sign_in("mail.lab", "ana", "right horse", THIEF) is None
    assert r.s.valid("mail.lab", session, THIEF) is None


def test_a_blocked_source_that_goes_on_is_blocked_once():
    r = Rig()
    r.guess(THIEF, 9)
    assert r.blocked == [THIEF]


def test_the_fakes_own_password_still_cuts_its_laptop_and_user():
    r = Rig()
    r.s.sign_in(FAKES[0].service, "ana", FAKES[0].password, THIEF)
    assert r.isolated == ["ANA-PC"] and {"user": "ana"} in r.cuts


def test_visiting_a_decoy_page_cuts_nobody():
    r = Rig()
    site = Site(FAKES[0].service, ["a", "b", "c", "d", "e", "f"], b"s" * 32, r.s, on_visit=r.touches.append,
                laptop="ANA-PC")
    for _ in range(50):
        site.respond("GET", "/", {}, "", THIEF)
        site.respond("GET", site.login_path, {}, "", THIEF)
    assert len(r.touches) == 100 and r.cuts == [] and r.blocked == [] and r.isolated == []


@pytest.mark.parametrize("delay,early", [(0.0, [THIEF]), (5.0, [])])
def test_a_block_keeps_the_configured_delay(delay, early):
    now = [0.0]
    r = Rig(delay=delay, clock=lambda: now[0])
    r.guess(THIEF)
    assert r.blocked == early
    now[0] = 6.0
    r.s.settle()
    assert r.blocked == [THIEF]


def test_a_block_comes_back_after_a_restart(tmp_path):
    c = Controller(tmp_path / "journal")
    c.cut({"source": THIEF})
    r = Rig()
    reapply_cuts(Controller(tmp_path / "journal"), r.s, r.isolated.append, r.blocked.append)
    assert r.blocked == [THIEF] and r.isolated == []
    assert r.s.sign_in("mail.lab", "ana", "right horse", THIEF) is None


def test_the_served_sites_know_which_addresses_are_laptops():
    isolated, blocked = [], []
    config = {"real": [list(x)[:4] for x in [("mail.lab", "ana", "pw", "ANA-PC")]],
              "fake": [["reports.lab", "ana", "fp", "ANA-PC"]], "secret": "00" * 32, "delay": 0,
              "words": ["a", "b", "c", "d", "e", "f"], "laptops": {"BEN-PC": "10.0.0.6"}}
    _, signin = build(config, None, isolated.append, block=blocked.append)
    for source in ("10.0.0.6", THIEF):
        for i in range(3):
            signin.sign_in("reports.lab", "ana", f"x{i}", source)
    assert isolated == ["BEN-PC"] and blocked == [THIEF]
