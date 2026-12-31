"""Render the demo engine's output (identity.demo.run) as a self-contained HTML page: the Jan-20 demo
VISUAL. Every number on the page comes from the passed-in `out` dict, so the visual can never drift from
the engine or show a hand-typed figure. No external resources (the lab is air-gapped and the page must open
anywhere offline). Colours are the data-viz skill's validated default palette; status colour never carries
meaning alone -- it is always paired with an icon and a text label (CVD-safe)."""
import html as _html
import os
import tempfile

from .demo import run

# Validated default palette (data-viz skill references/palette.md). Status is fixed across modes.
_GOOD = "#0aac23"       # caught + cut: the defence worked
_CRIT = "#dc3c3d"       # reached the file undetected: the attacker won
_ACCENT = "#257de0"


def _esc(s):
    return _html.escape(str(s))


def _pct(x):
    return f"{x:.0%}"


# Inline SVG icons (no external resources). stroke=currentColor so they take the surrounding colour.
_ALERT = ('<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" '
          'stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
          '<path d="M12 9v4"/><path d="M12 17h.01"/>'
          '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/></svg>')
_CHECK = ('<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" '
          'stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
          '<path d="M20 6 9 17l-5-5"/></svg>')


def _meter(label, reached, runs, rate, danger):
    """One outcome bar. danger=True -> a bad outcome (attacker reached), critical colour + alert icon;
    danger=False -> a good outcome (caught + cut), good colour + check icon. Icon + label always present
    so the status colour never carries meaning on its own."""
    role = "crit" if danger else "good"
    icon = _ALERT if danger else _CHECK
    return (
        f'<div class="meter">'
        f'<div class="meter-head"><span class="ico {role}">{icon}</span>'
        f'<span class="meter-label">{_esc(label)}</span>'
        f'<span class="meter-num">{reached}<span class="of">/{runs}</span>'
        f'<span class="meter-pct {role}">{_pct(rate)}</span></span></div>'
        f'<div class="track"><div class="fill {role}" style="width:{rate*100:.1f}%"></div></div>'
        f'</div>')


def _arm(num, title, kind, meters, note=""):
    tag = {"bad": "Attacker wins", "good": "Defended"}[kind]
    note_html = f'<p class="arm-note">{note}</p>' if note else ""
    return (
        f'<section class="arm {kind}">'
        f'<div class="arm-top"><span class="arm-n">{num}</span>'
        f'<h3>{_esc(title)}</h3><span class="verdict {kind}">{tag}</span></div>'
        f'{"".join(meters)}{note_html}</section>')


def render(out: dict) -> str:
    b = out["baseline_no_fakes"]
    a = out["attacker"]
    su = out["session_ride"]["undefended"]
    sd = out["session_ride"]["defended"]
    n = out["normal"]
    r = out["restart"]
    runs = b["runs"]
    fakes = a["fakes"]

    caveats = "".join(f"<li>{_esc(c)}</li>" for c in out["caveats"])

    arm1 = _arm("1", "Today's laptop - no decoys", "bad", [
        _meter("Attacker reached the real file", b["reached"], b["runs"], b["reach_rate"], True),
        _meter("A decoy caught the attacker", b["detected"], b["runs"], b["detect_rate"], False),
    ], "The thief steals the saved logins and signs in. Nothing is watching; the real account falls every time.")

    arm2 = _arm("2", "With the decoy pack - stolen password", "good", [
        _meter("Attacker reached the real file", a["reached"], a["runs"], a["reach_rate"], True),
        _meter("A decoy caught the attacker, access cut", a["detected"], a["runs"], a["detect_rate"], False),
    ], f"The same attack, now against {fakes} decoys salted among the real logins. The first fake tried raises "
       f"the alarm and cuts access &mdash; breach odds fall to about 1 in {fakes + 1}.")

    ride = (
        '<section class="arm good wide">'
        '<div class="arm-top"><span class="arm-n">2b</span>'
        '<h3>With the decoy pack - stolen live session</h3>'
        '<span class="verdict good">Defended in v1</span></div>'
        '<p class="arm-note">A cleverer thief rides the already signed-in session instead of a password. '
        'Without fake session cookies this slips straight past &mdash; the gap version one closes.</p>'
        '<div class="split">'
        f'<div class="half"><div class="half-h">Without fake session cookies</div>'
        f'{_meter("Reached the real file", su["reached"], su["runs"], su["reach_rate"], True)}'
        f'{_meter("Caught + cut", su["detected"], su["runs"], su["detect_rate"], False)}</div>'
        f'<div class="half"><div class="half-h">With fake session cookies (v1)</div>'
        f'{_meter("Reached the real file", sd["reached"], sd["runs"], sd["reach_rate"], True)}'
        f'{_meter("Caught + cut", sd["detected"], sd["runs"], sd["detect_rate"], False)}</div>'
        '</div></section>')

    works = "works normally" if n["reached"] else "was blocked"
    arm3 = (
        '<section class="arm good">'
        '<div class="arm-top"><span class="arm-n">3</span>'
        '<h3>The real employee</h3><span class="verdict good">No false alarm</span></div>'
        f'<div class="statline"><span class="ico good">{_CHECK}</span>'
        f'<span>The employee {works} &mdash; <strong>{n["logins_touched"]}</strong> decoys touched, '
        f'<strong>{n["cuts"]}</strong> cut-offs</span></div>'
        '<p class="arm-note">The decoys are invisible to the person who belongs here. '
        'Never annoy the customer.</p></section>')

    survived = r["cut_before_restart"] and r["cut_after_restart"]
    orders = ", ".join(
        ("laptop " + o["laptop"]) if "laptop" in o else ("user " + o["user"])
        for o in r["orders_in_journal"])
    durability = (
        '<section class="durability">'
        f'<span class="ico {"good" if survived else "crit"}">{_CHECK if survived else _ALERT}</span>'
        '<div><h3>The cut survives a restart</h3>'
        f'<p>Pull the plug and boot again: the cut-off is still in force '
        f'({_esc(orders)}). A reboot is not an escape.</p></div></section>')

    rows = "".join(
        f"<tr><td>{_esc(name)}</td><td>{d['reached']}/{d['runs']}</td><td>{_pct(d['reach_rate'])}</td>"
        f"<td>{d['detected']}/{d['runs']}</td><td>{_pct(d['detect_rate'])}</td></tr>"
        for name, d in [
            ("1 - no decoys", b), ("2 - decoy pack, password", a),
            ("2b - session ride, undefended", su), ("2b - session ride, v1", sd)])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Workstation decoy pack - demo results</title>
<style>
:root {{
  color-scheme: light dark;
  --surface: #ffffff; --panel: #f6f7f9; --line: #e6e8ec;
  --ink: #191919; --muted: #666666; --accent: {_ACCENT};
  --good: {_GOOD}; --crit: {_CRIT};
  --track: #edeff2;
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    --surface: #191919; --panel: #202227; --line: #2e3137;
    --ink: #efefef; --muted: #9c9c9c; --accent: #338ced;
    --track: #2a2d33;
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; background: var(--surface); color: var(--ink);
  font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  -webkit-font-smoothing: antialiased;
}}
.wrap {{ max-width: 920px; margin: 0 auto; padding: 48px 24px 72px; }}
header {{ border-bottom: 1px solid var(--line); padding-bottom: 28px; margin-bottom: 32px; }}
.eyebrow {{ font-size: 13px; font-weight: 600; letter-spacing: .08em; text-transform: uppercase;
  color: var(--accent); margin: 0 0 10px; }}
h1 {{ font-size: 30px; line-height: 1.2; margin: 0 0 12px; letter-spacing: -.02em; }}
.sub {{ color: var(--muted); margin: 0; font-size: 15px; }}
.honesty {{ background: var(--panel); border: 1px solid var(--line); border-radius: 12px;
  padding: 18px 20px; margin-bottom: 36px; }}
.honesty h2 {{ font-size: 13px; letter-spacing: .06em; text-transform: uppercase; color: var(--muted);
  margin: 0 0 10px; }}
.honesty p {{ margin: 0 0 8px; font-size: 14.5px; }}
.honesty ul {{ margin: 8px 0 0; padding-left: 20px; color: var(--muted); font-size: 14px; }}
.honesty li {{ margin: 4px 0; }}
.arm {{ background: var(--panel); border: 1px solid var(--line); border-radius: 14px;
  padding: 22px 24px; margin-bottom: 18px; }}
.arm-top {{ display: flex; align-items: center; gap: 12px; margin-bottom: 16px; }}
.arm-n {{ flex: none; width: 30px; height: 30px; border-radius: 8px; background: var(--accent);
  color: #fff; font-weight: 700; font-size: 14px; display: grid; place-items: center; }}
.arm-top h3 {{ font-size: 18px; margin: 0; flex: 1; letter-spacing: -.01em; }}
.verdict {{ flex: none; font-size: 12px; font-weight: 700; padding: 4px 10px; border-radius: 999px; }}
.verdict.bad {{ color: var(--crit); background: color-mix(in srgb, var(--crit) 14%, transparent); }}
.verdict.good {{ color: var(--good); background: color-mix(in srgb, var(--good) 16%, transparent); }}
.meter {{ margin: 12px 0; }}
.meter-head {{ display: flex; align-items: center; gap: 8px; font-size: 14px; margin-bottom: 6px; }}
.meter-label {{ flex: 1; }}
.meter-num {{ font-variant-numeric: tabular-nums; font-weight: 600; color: var(--muted); }}
.meter-num .of {{ color: var(--muted); font-weight: 400; }}
.meter-pct {{ margin-left: 10px; font-weight: 700; }}
.meter-pct.crit, .ico.crit {{ color: var(--crit); }}
.meter-pct.good, .ico.good {{ color: var(--good); }}
.ico {{ display: inline-flex; vertical-align: middle; }}
.track {{ height: 9px; background: var(--track); border-radius: 999px; overflow: hidden; }}
.fill {{ height: 100%; border-radius: 999px; }}
.fill.crit {{ background: var(--crit); }}
.fill.good {{ background: var(--good); }}
.arm-note {{ color: var(--muted); font-size: 14px; margin: 14px 0 0; }}
.arm.wide .split {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-top: 4px; }}
.half-h {{ font-size: 13px; font-weight: 600; color: var(--muted); margin-bottom: 4px;
  padding-bottom: 6px; border-bottom: 1px solid var(--line); }}
.statline {{ display: flex; align-items: center; gap: 10px; font-size: 15px; }}
.statline strong {{ color: var(--ink); }}
.durability {{ display: flex; gap: 14px; align-items: flex-start; background: var(--panel);
  border: 1px solid var(--line); border-radius: 14px; padding: 20px 24px; margin: 18px 0 36px; }}
.durability h3 {{ margin: 0 0 4px; font-size: 16px; }}
.durability p {{ margin: 0; color: var(--muted); font-size: 14px; }}
.durability .ico svg {{ width: 22px; height: 22px; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
caption {{ text-align: left; font-size: 13px; letter-spacing: .06em; text-transform: uppercase;
  color: var(--muted); margin-bottom: 10px; }}
th, td {{ text-align: right; padding: 8px 10px; border-bottom: 1px solid var(--line);
  font-variant-numeric: tabular-nums; }}
th:first-child, td:first-child {{ text-align: left; }}
thead th {{ color: var(--muted); font-weight: 600; }}
footer {{ color: var(--muted); font-size: 13px; margin-top: 40px; border-top: 1px solid var(--line);
  padding-top: 18px; }}
.how {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-bottom: 32px; }}
.how-card {{ background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 16px 18px; }}
.how-card h4 {{ margin: 0 0 6px; font-size: 14.5px; color: var(--accent); letter-spacing: -.01em; }}
.how-card p {{ margin: 0; font-size: 13.5px; color: var(--muted); line-height: 1.45; }}
@media (max-width: 620px) {{ .arm.wide .split, .how {{ grid-template-columns: 1fr; }} h1 {{ font-size: 24px; }} }}
</style>
</head>
<body>
<div class="wrap">
<header>
  <p class="eyebrow">Workstation decoy pack &middot; for security &amp; IT teams and the owners who carry the risk</p>
  <h1>Steal a login from this laptop, and you use a decoy &mdash; and you're locked out.</h1>
  <p class="sub">A real laptop carries dozens of saved logins and live sessions. We salt in decoys an attacker
  can't tell from the real ones; the moment a stolen decoy is used it raises an alarm and cuts that account's
  sessions &mdash; on the device and everywhere it's signed in. Below, the same attack with and without the
  pack, measured over {runs} runs against {fakes} decoys.</p>
</header>

<div class="how">
  <div class="how-card"><h4>Indistinguishable</h4><p>Each decoy login and session cookie has the exact shape
  of a real one. An attacker who steals the store can't filter the fakes out.</p></div>
  <div class="how-card"><h4>No shared weakness</h4><p>Decoys are generated from a secret unique to each
  install, so cracking one laptop reveals nothing about the next. Scale is the defence.</p></div>
  <div class="how-card"><h4>Detect, then cut</h4><p>Using any decoy raises an alarm in milliseconds and
  revokes that account's sessions everywhere &mdash; not just on the laptop.</p></div>
</div>

<div class="honesty">
  <h2>Measured honestly &mdash; what this demo is, and what it isn't</h2>
  <p><strong>The attacker we simulate:</strong> {_esc(out["attacker_model"])}</p>
  <ul>{caveats}</ul>
</div>

{arm1}
{arm2}
{ride}
{arm3}
{durability}

<table>
  <caption>All scenarios, the numbers behind the bars</caption>
  <thead><tr><th>Scenario</th><th>Reached</th><th>Reach rate</th><th>Caught</th><th>Catch rate</th></tr></thead>
  <tbody>{rows}</tbody>
</table>

<footer>
  Generated from <code>identity.demo</code>. In-process simulation on invented data &mdash; no real accounts,
  no customer data. Scale compensates for imperfect fakes; a flaw shared by all fakes defeats it.
</footer>
</div>
</body>
</html>
"""


def spec(out: dict) -> dict:
    """The demo CONTENT as structured data for session B to build the site section from: numbers live from
    the engine, copy authored to fit the site. Keeps one hand (B's) on the visual design -- B renders this
    into the site's design system (dark, IBM Plex + Newsreader, amber=the alarm moment, teal=cut/pass)."""
    b = out["baseline_no_fakes"]
    a = out["attacker"]
    su = out["session_ride"]["undefended"]
    sd = out["session_ride"]["defended"]
    n = out["normal"]
    r = out["restart"]
    fakes = a["fakes"]

    def arm(aid, title, meaning, verdict, d):
        return {"id": aid, "title": title, "meaning": meaning, "verdict": verdict,
                "reached": d["reached"], "runs": d["runs"], "reach_rate": d["reach_rate"],
                "caught": d["detected"], "catch_rate": d["detect_rate"]}

    return {
        "meta": {"runs": b["runs"], "fakes": fakes, "source": "identity.demo.run",
                 "note": "numbers are live from the engine; copy is authored for the site"},
        "arms": [
            arm("1", "Today's laptop - no decoys",
                "The thief steals the saved logins and signs in. Nothing is watching; the real account "
                "falls every time.", "attacker-wins", b),
            arm("2", "With the decoy pack - stolen password",
                f"The same attack against {fakes} decoys salted among the real logins. The first fake tried "
                f"trips the alarm and cuts access - breach odds about 1 in {fakes + 1}.", "defended", a),
        ],
        "session_ride": {
            "meaning": "A cleverer thief rides the already signed-in session instead of a password - the gap "
                       "version one closes.",
            "undefended": arm("2b-undefended", "Stolen live session - without fake session cookies",
                              "Riding the real session reaches the file and trips nothing.", "attacker-wins", su),
            "defended": arm("2b-defended", "Stolen live session - with fake session cookies (v1)",
                            "Riding a fake session cookie lights the alarm and cuts the account everywhere.",
                            "defended", sd),
        },
        "employee": {"title": "The real employee", "verdict": "defended", "works": n["reached"],
                     "decoys_touched": n["logins_touched"], "cuts": n["cuts"],
                     "meaning": "The decoys are invisible to the person who belongs here. "
                                "Never annoy the customer."},
        "durability": {"survives": r["cut_before_restart"] and r["cut_after_restart"],
                       "orders": ", ".join(("laptop " + o["laptop"]) if "laptop" in o else ("user " + o["user"])
                                           for o in r["orders_in_journal"]),
                       "meaning": "Pull the plug and boot again: the cut is still in force. "
                                  "A reboot is not an escape."},
        "honesty": {"attacker": out["attacker_model"], "caveats": list(out["caveats"])},
        "table": [{"scenario": name, "reached": f"{d['reached']}/{d['runs']}", "reach_rate": d["reach_rate"],
                   "caught": f"{d['detected']}/{d['runs']}", "catch_rate": d["detect_rate"]}
                  for name, d in [("No decoys", b), ("Decoy pack / password", a),
                                  ("Session ride / undefended", su), ("Session ride / v1", sd)]],
        "design_cues": {"amber_signal": "fires once, at the ride/alarm moment (--signal #f3a24b)",
                        "teal_good": "marks cut-confirmed / pass (--good #52c7b8)",
                        "real_bright": "the real login is bright (--real)",
                        "fake_muted": "the decoys are muted slate (--fake)"},
    }


def build(html_path, journal_path, fakes_n=100, runs=20):
    """Run the demo engine and write the visual to html_path. Returns the engine output it rendered."""
    out = run(journal_path, fakes_n=fakes_n, runs=runs)
    with open(html_path, "w") as f:
        f.write(render(out))
    return out


if __name__ == "__main__":
    import json as _json
    import sys
    args = sys.argv[1:]
    with tempfile.TemporaryDirectory() as d:
        out = run(os.path.join(d, "journal.jsonl"), fakes_n=100, runs=20)
    if "--spec" in args:
        dest = next((a for a in args if not a.startswith("-")), "docs/demo/content-spec.json")
        os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
        with open(dest, "w") as f:
            _json.dump(spec(out), f, indent=2)
    else:
        dest = next((a for a in args if not a.startswith("-")), "docs/demo/index.html")
        os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
        with open(dest, "w") as f:
            f.write(render(out))
    print("wrote", dest)
