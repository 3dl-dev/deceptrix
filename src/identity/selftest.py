"""Defensive acceptance self-test for Deceptrix: plant fakes, use one, and confirm the alarm and the cut.

  python3 -m identity.selftest --plant-use-detect     # a used fake raises an alarm the controller records
  python3 -m identity.selftest --real-login-no-alarm  # a real login raises nothing
  python3 -m identity.selftest --plant-use-cut        # a used fake cuts the laptop and ends the user's sessions
  python3 -m identity.selftest --residue-clean        # uninstall leaves no residue

Everything runs in-process on invented data through the SAME decision engine (SignIn) and durable record
(Controller) a real install uses. It never runs an attack tool and never touches a network: the "use" of a
fake is a controlled sign-in, exactly what the deployment recipe's acceptance describes."""
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from world.seed import new_seed

from .controller import Controller
from .laptop import plan
from .signin import Login, SignIn

WORDS = ["invoice", "supplier", "audit", "shipment", "payroll", "budget",
         "contract", "ledger", "travel", "vendor", "roster", "catalog"]
NOW = datetime(2026, 12, 26, 20, tzinfo=timezone.utc)
LAPTOP = "LT-selftest"
USER = "sam.rivera"


def _lab(secret, journal, real=5, fake=60, delay=0):
    """Build the real production wiring from a seed: plan the logins, enrol the fakes' metadata into a
    controller, and stand up the SignIn decision wired to that controller."""
    p = plan(real, fake, "corp.internal", USER, LAPTOP, WORDS, secret, NOW, delay)
    reals = [Login(*x) for x in p.config["real"]]
    fakes = [Login(*x) for x in p.config["fake"]]
    c = Controller(journal)
    c.enrol([{"id": f"f{i}", "service": f.service, "user": f.user, "laptop": f.laptop}
             for i, f in enumerate(fakes)])
    cuts = []
    s = SignIn(reals, fakes, alert=c.touch, isolate=cuts.append, delay=p.config["delay"],
               cut_log=lambda e: c.cut(e["target"]), secret=secret)
    return c, s, cuts, reals, fakes


def plant_use_detect(secret, workdir):
    journal = Path(workdir) / "journal"
    c, s, cuts, reals, fakes = _lab(secret, journal)
    f = fakes[0]
    s.sign_in(f.service, f.user, f.password, "203.0.113.7")   # present a planted fake (a controlled use)
    alarmed = any(t["kind"] == "login" for t in c.touches)
    leaked = f.password in journal.read_text()
    return (alarmed and not leaked), f"alarm_recorded={alarmed} credential_leaked={leaked}"


def real_login_no_alarm(secret, workdir):
    journal = Path(workdir) / "journal"
    c, s, cuts, reals, fakes = _lab(secret, journal)
    before = len(c.touches)
    r = reals[0]
    tok = s.sign_in(r.service, r.user, r.password, "10.0.0.5")
    ok = bool(tok) and len(c.touches) == before and not cuts
    return ok, f"got_session={bool(tok)} new_touches={len(c.touches) - before} cuts={len(cuts)}"


def plant_use_cut(secret, workdir):
    journal = Path(workdir) / "journal"
    c, s, cuts, reals, fakes = _lab(secret, journal)
    f = fakes[0]
    s.sign_in(f.service, f.user, f.password, "203.0.113.7")
    laptop_cut = c.is_cut({"laptop": LAPTOP})
    user_cut = c.is_cut({"user": f.user})
    survived = Controller(journal).is_cut({"laptop": LAPTOP})   # pull the plug, bring it back
    ok = laptop_cut and user_cut and survived
    return ok, f"laptop_cut={laptop_cut} user_cut={user_cut} survives_restart={survived}"


def residue_clean(secret, workdir):
    """An install keeps its own artifacts -- the minted seed and the controller journal -- inside one
    folder; uninstall removes the folder and leaves nothing outside it."""
    parent = Path(workdir)
    before = set(parent.iterdir())
    install = parent / "install"
    install.mkdir()
    (install / ".deceptrix-seed").write_bytes(secret)
    c, s, cuts, reals, fakes = _lab(secret, install / "journal")
    s.sign_in(fakes[0].service, fakes[0].user, fakes[0].password, "203.0.113.7")   # produce a journal entry
    planted = (install / ".deceptrix-seed").exists() and (install / "journal").exists()
    shutil.rmtree(install)                                      # uninstall
    after = set(parent.iterdir())
    ok = planted and not install.exists() and after == before
    return ok, f"planted={planted} removed={not install.exists()} nothing_outside={after == before}"


CHECKS = {
    "--plant-use-detect": plant_use_detect,
    "--real-login-no-alarm": real_login_no_alarm,
    "--plant-use-cut": plant_use_cut,
    "--residue-clean": residue_clean,
}


def _main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="identity.selftest",
                                 description="Defensive plant/use/alarm/cut self-test (no attack tool, no network).")
    for flag in CHECKS:
        ap.add_argument(flag, action="store_true")
    ap.add_argument("--seed", default=None, help="seed hex (default: mint a fresh one)")
    args = ap.parse_args(argv)
    chosen = [f for f in CHECKS if getattr(args, f[2:].replace("-", "_"))]
    if not chosen:
        ap.error("choose at least one check, e.g. --plant-use-detect")
    secret = bytes.fromhex(args.seed) if args.seed else new_seed()
    rc = 0
    with tempfile.TemporaryDirectory() as d:
        for flag in chosen:
            wd = Path(d) / flag[2:]
            wd.mkdir()
            ok, detail = CHECKS[flag](secret, wd)
            print(f"{'PASS' if ok else 'FAIL'} {flag[2:]} ({detail})")
            rc = rc or (0 if ok else 1)
    return rc


if __name__ == "__main__":
    raise SystemExit(_main())
