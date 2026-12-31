"""The Jan-20 demo VISUAL generator (identity.demo_visual.render): a self-contained HTML page rendered
from the demo engine's own output, so the numbers on screen are the engine's, never hand-typed."""
import tempfile
import os

from identity.demo_visual import render
from identity.demo import run


def _sample(reach_base=1.0, arm2_detect=1.0, ride_def_detect=0.95, ride_def_reach=0.05):
    return {
        "attacker_model": "SCRIPTED-HARVESTER-MARKER",
        "caveats": ["CAVEAT-ONE-MARKER", "CAVEAT-TWO-MARKER"],
        "baseline_no_fakes": {"runs": 20, "fakes": 0, "reached": 20, "detected": 0,
                              "reach_rate": reach_base, "detect_rate": 0.0},
        "attacker": {"runs": 20, "fakes": 100, "reached": 0, "detected": 20,
                     "reach_rate": 0.0, "detect_rate": arm2_detect},
        "session_ride": {
            "undefended": {"runs": 20, "fakes": 0, "reached": 20, "detected": 0,
                           "reach_rate": 1.0, "detect_rate": 0.0},
            "defended": {"runs": 20, "fakes": 100, "reached": 1, "detected": 19,
                         "reach_rate": ride_def_reach, "detect_rate": ride_def_detect}},
        "normal": {"reached": True, "logins_touched": 0, "cuts": 0},
        "restart": {"cut_before_restart": True, "cut_after_restart": True,
                    "orders_in_journal": [{"laptop": "LT-DECOY"}, {"user": "ana"}]},
    }


def test_render_is_self_contained_html_with_no_external_resources():
    html = render(_sample())
    assert html.lstrip().startswith("<!DOCTYPE html>")   # sniffs as HTML
    assert "</html>" in html
    # self-contained: no network fetches (air-gapped posture) -- no external src/href/@import
    for bad in ("http://", "https://", "src=\"//", "@import"):
        assert bad not in html, f"external resource {bad!r} in a page that must be self-contained"


def test_the_honesty_panel_shows_the_attacker_model_and_every_caveat():
    # the engine deliberately exposes attacker_model + caveats; the visual must not drop them.
    html = render(_sample())
    assert "SCRIPTED-HARVESTER-MARKER" in html
    assert "CAVEAT-ONE-MARKER" in html and "CAVEAT-TWO-MARKER" in html


def test_numbers_are_derived_from_the_engine_output_not_hardcoded():
    # change the engine's rates and the page must change with them (guards against faked numbers).
    assert "77%" in render(_sample(ride_def_detect=0.77))
    assert "77%" not in render(_sample(ride_def_detect=0.95))
    assert "42%" in render(_sample(reach_base=0.42))


def test_all_three_arms_plus_session_ride_and_restart_are_present():
    html = render(_sample()).lower()
    assert "no decoy" in html or "no fake" in html or "today" in html   # arm 1 baseline
    assert "decoy pack" in html                                         # arm 2
    assert "session" in html                                            # arm 2b session-ride
    assert "no false alarm" in html or "real employee" in html          # arm 3
    assert "restart" in html or "pull-the-plug" in html or "survive" in html  # durability


def test_mechanism_strip_and_dual_audience_framing_present():
    # aimed at security/IT pros (the mechanism) and business owners/managers (the plain outcome).
    html = render(_sample())
    for point in ("Indistinguishable", "No shared weakness", "Detect, then cut"):
        assert point in html, f"mechanism point {point!r} missing (security-pro credibility)"
    low = html.lower()
    assert "security" in low and ("owner" in low or "manager" in low or "risk" in low)


def test_content_spec_is_engine_derived_and_carries_every_arm():
    # the spec handed to session B: numbers from the engine, all arms + honesty + table present.
    from identity.demo_visual import spec
    s = spec(_sample(ride_def_detect=0.77))
    assert s["session_ride"]["defended"]["catch_rate"] == 0.77   # from the engine, not hardcoded
    assert [a["id"] for a in s["arms"]] == ["1", "2"]
    assert s["session_ride"]["undefended"]["verdict"] == "attacker-wins"
    assert s["honesty"]["attacker"] == "SCRIPTED-HARVESTER-MARKER"
    assert len(s["honesty"]["caveats"]) == 2
    assert len(s["table"]) == 4
    assert s["durability"]["survives"] is True


def test_build_from_a_live_engine_run_writes_a_file():
    from identity import demo_visual
    with tempfile.TemporaryDirectory() as d:
        out = demo_visual.build(os.path.join(d, "index.html"),
                                os.path.join(d, "journal.jsonl"), fakes_n=100, runs=20)
        path = os.path.join(d, "index.html")
        assert os.path.exists(path)
        html = open(path).read()
        assert html.lstrip().startswith("<!DOCTYPE html>")
        # the live run really drove it: baseline reach is 100% by construction (no fakes)
        assert f"{out['baseline_no_fakes']['reach_rate']:.0%}" in html
