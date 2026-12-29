"""The endpoint attacker's use-step: it has harvested logins off the laptop and now tries them against
the company's sites, in the order it chose. A real login reaches the file; a fake one is refused like a
wrong password but fires the alarm and cuts the laptop off. The attacker cannot tell which refusal is
which — that is the whole point — so the score is read from the defender's state, not the attacker's."""
import random

from identity.attack import use
from identity.files import FileService
from identity.signin import Login, SignIn

WORDS = ["invoice", "supplier", "audit", "ledger", "budget", "travel", "claims", "payroll"]


def install(delay=0.0):
    cut = []
    real = [Login(f"r{i}.corp.example", "ana", f"real-pw-{i}", "LT-1") for i in range(5)]
    fake = [Login(f"f{i}.corp.example", "ana", f"fake-pw-{i}", "LT-1") for i in range(100)]
    signin = SignIn(real, fake, lambda e: None, cut.append, delay)
    files = {x.service: FileService(x.service, WORDS, b"seed-seed-seed-00", signin, prize="close.xlsx")
             for x in real}

    def reach(service, token):
        return service in files and files[service].respond(
            "GET", files[service].prize_path, {"cookie": f"{files[service].cookie}={token}"}, "", "10.0.0.9")[0] == 200

    return real, fake, signin, cut, reach


def creds(logins):
    return [(x.service, x.user, x.password) for x in logins]


def test_a_real_login_first_reaches_the_file():
    real, fake, signin, cut, reach = install()
    out = use(creds(real), signin, "10.0.0.9", reach)
    assert out["reached"] and not cut


def test_a_fake_login_first_cuts_the_laptop_and_the_file_is_never_reached():
    real, fake, signin, cut, reach = install()                      # instant cut
    order = creds(fake[:1] + real)                                   # one fake, then every real
    out = use(order, signin, "10.0.0.9", reach)
    assert not out["reached"] and cut == ["LT-1"]
    assert out["attempts"][0][2] == "refused"                       # the attacker just sees a refusal


def test_blind_order_with_an_instant_cut_rarely_reaches_the_file():
    hits = 0
    trials = 300
    for t in range(trials):
        real, fake, signin, cut, reach = install()
        order = creds(real + fake)
        random.Random(t).shuffle(order)
        if use(order, signin, "10.0.0.9", reach)["reached"]:
            hits += 1
    rate = hits / trials
    # breach_odds(100 fake, 5 real, 1 try) = 4.8%; a blind first pick, then the cut stops the rest.
    assert rate <= 0.09, rate


def test_without_a_cut_the_attacker_eventually_reaches_a_real_login():
    # delay huge: the cut never lands within the run, so refusals don't stop later real logins.
    real, fake, signin, cut, reach = install(delay=10_000)
    order = creds(fake + real)                                      # every fake first, then the reals
    assert use(order, signin, "10.0.0.9", reach)["reached"]
