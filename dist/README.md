# Run Deceptrix as a skill

Deceptrix is built to be operated by an AI assistant. `deceptrix/config.json` is its
[hoistable](https://github.com/baron-3dl/hoistable) recipe: the Layer-2 description of how to
clone, install, and self-prove Deceptrix on a machine, graded against reality.

## Get the one-file skill

Run the hoistable builder against this recipe with a current harness pin:

```
python3 builder/emit.py <this-repo>/dist/deceptrix --kit <hoistable-operators.tgz> \
  --out deceptrix.hoist.SKILL.md
```

That emits `deceptrix.hoist.SKILL.md`, a self-extracting skill. Drop it in an agent's skills
folder; on first use the agent self-extracts the pinned harness, clones this repo, installs
it, and runs the self-proof, reporting an honest pass/fail. The emitted file pins the harness
by `sha256`, so point `--kit` at the harness release you trust.

## Or run the self-proof directly

No skill needed to see it work. From a clone of this repo:

```
pip install -e .
python3 -m decoy.selfcheck --no-attack-tools
python3 -m identity.selftest --plant-use-detect --real-login-no-alarm --plant-use-cut --residue-clean
```

You should see the safety check pass, then four `PASS` lines: a planted fake raises the alarm
the controller records (without logging the credential), a real login stays silent, a used
fake cuts the laptop and the user and the cut survives a restart, and uninstall leaves no
residue. All of it on invented data, with a per-install seed, and no attack tools.

## See the side-by-side demo

```
python3 tools/demo/run_demo.py
```

Runs the same attack twice, with and without the decoy pack, and prints the result: without
fakes the scripted harvester reaches the file every run; with them it is caught every run, one
alarm cuts access, and the cut survives a controller restart. The `demo` profile in the recipe
runs this for you. It is a simulation (a scripted attacker, in-process, no real sign-in), not a
live deployment.

## See the served system on loopback (watch / enforce)

```
python3 -m identity.deploy --loopback-acceptance --mode watch
python3 -m identity.deploy --loopback-acceptance --mode enforce
```

One step past the in-process self-proof: this stands up the real controller and the served
decoy and real sites on `127.0.0.1`, then drives a real HTTP login through the whole path
(socket to site to sign-in to controller). In `watch`, a used fake raises the alarm in the
controller and nothing is cut; in `enforce`, it also cuts the laptop and the user. A real login
over HTTP stays silent in both. The cut is recorded in the controller journal only, never the
host firewall. The `watch` and `enforce` profiles in the recipe run these for you.

## What this proves, and what comes next

The self-proof and the loopback deploy show the engine works, end to end, on your machine. Pointing
it at a live network (survey a real host, fit fakes to it, plant, watch, then enforce against your
real sign-in) is the operator step: it runs on a target you own or have consent for, behind a
controller you host. Decoys run only on a network you control. The lab has run that path end to
end; packaging it as one graded command against a consented target is the next build.
