# Run Deceptrix as a skill

The skill lets an AI assistant download Deceptrix and run its self-test on your machine. The same
recipe can also run the demo and the decoy sites below. **None of it protects anything yet:** it doesn't
look at your logins, plant anything on your laptops, or guard a network. Those are planned; the [README](../README.md) says what comes in which release.

`deceptrix/config.json` is the [hoistable](https://github.com/baron-3dl/hoistable) recipe the skill is
built from.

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
fake gets a cut recorded for its laptop and user that is still there after a restart, and
the test cleans up its own folder. It uses invented data and no attack tools, and
cuts off no real machine or account.

## See the side-by-side demo

```
python3 tools/demo/run_demo.py
```

Runs the same attack with and without the decoy pack, 20 times each, and prints the result: without
fakes the scripted harvester reaches the file every run; with 100 fakes, a thief trying
stolen passwords is caught in 20 of 20 runs, and one trying stolen sign-in cookies in 19 of 20. The cut
survives a controller restart. The `demo` profile in the recipe
runs this for you. It is a simulation (a scripted attacker, in-process, no real sign-in), not a
live deployment.

## See the served system on loopback (watch / enforce)

```
python3 -m identity.deploy --loopback-acceptance --mode watch
python3 -m identity.deploy --loopback-acceptance --mode enforce
```

This starts the controller and the decoy sites on `127.0.0.1`, then signs in to them over HTTP.
In `watch`, a used fake raises the alarm and nothing is cut. In `enforce`, a cut of the laptop and
user is also recorded, in the controller's log only: your firewall and accounts are not touched. A
real login raises nothing in either.

## What this shows, and what it doesn't

These commands show that the alarm and the decision work on your machine. They don't show Deceptrix
protecting a laptop or a network, and no command here can do that yet. Parts of that path have run in
our lab. The first release that puts it in one installer is being built.
