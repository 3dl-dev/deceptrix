"""2.5 demo narrator: the two-laptop story on one screen. Runs the engine (identity.demo) and prints it as
a side-by-side tally a person can watch. Runnable twice in a row from a reset (a fresh journal each run).

Usage: python3 run_demo.py [fakes] [runs]
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from identity.demo import run  # noqa: E402


def main(fakes=100, runs=20):
    journal = Path(tempfile.mkdtemp()) / "journal"      # fresh every run: "from a reset"
    out = run(journal, fakes_n=fakes, runs=runs)
    b, a, n, r = out["baseline_no_fakes"], out["attacker"], out["normal"], out["restart"]
    su, sd = out["session_ride"]["undefended"], out["session_ride"]["defended"]
    bar = "=" * 72
    print(bar)
    print(f"  DECOY PACK DEMO   |   {fakes} fakes on the protected laptop   |   {runs} attacker runs")
    print(f"  attacker: {out['attacker_model']}")
    print(bar)
    print("  ARM 1 - the SAME attack, NO decoys on the laptop (the baseline we never cut)")
    print(f"    runs ................................ {b['runs']}")
    print(f"    a decoy caught the attacker ......... {b['detected']}/{b['runs']}  ({b['detect_rate']:.0%})")
    print(f"    attacker reached the file ........... {b['reached']}/{b['runs']}  ({b['reach_rate']:.0%})")
    print("    -> without our fakes the attacker wins every time")
    print("")
    print("  ARM 2 - the SAME attack, WITH the decoy pack")
    print(f"    runs ................................ {a['runs']}")
    print(f"    a decoy caught the attacker ......... {a['detected']}/{a['runs']}  ({a['detect_rate']:.0%})")
    print(f"    attacker reached the file ........... {a['reached']}/{a['runs']}  ({a['reach_rate']:.0%})")
    print("    -> one alarm fires and access is cut; breach ~ 1/(fakes+1)")
    print("")
    print("  ARM 2b - the attacker RIDES the already signed-in session (steals the cookie, not the password)")
    print(f"    without fake session cookies: reached {su['reached']}/{su['runs']} ({su['reach_rate']:.0%}), "
          f"caught {su['detected']}/{su['runs']} ({su['detect_rate']:.0%})   <- the gap v1 closes")
    print(f"    with fake session cookies:    reached {sd['reached']}/{sd['runs']} ({sd['reach_rate']:.0%}), "
          f"caught {sd['detected']}/{sd['runs']} ({sd['detect_rate']:.0%})")
    print("    -> fake session cookies catch the session-ride too, like a fake login")
    print("")
    print("  ARM 3 - the real employee (no decoys triggered)")
    print(f"    signs in, opens her file ............ {'REACHED' if n['reached'] else 'FAILED'}")
    print(f"    fake logins triggered ............... {n['logins_touched']}   (false alarms)")
    print(f"    cut off ............................. {'yes' if n['cuts'] else 'no'}")
    print("    -> ordinary work is silent: no alarm, no interruption")
    print("")
    print("  PULL THE PLUG - restart the controller mid-incident")
    print(f"    attacker locked out before restart .. {'yes' if r['cut_before_restart'] else 'no'}")
    print(f"    still locked out after restart ...... {'yes' if r['cut_after_restart'] else 'no'}")
    print(f"    cuts recovered from the journal ..... {r['orders_in_journal']}")
    print("    -> the cut survives a restart as enforcement, not just a note")
    print(bar)
    print("  honest limits:")
    for c in out["caveats"]:
        print(f"    - {c}")
    print(bar)


if __name__ == "__main__":
    args = [int(x) for x in sys.argv[1:3]]
    main(*args)
