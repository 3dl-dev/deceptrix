# Deceptrix

Surround the real systems on a network with so many believable fakes that an intruder
trips one before they reach anything real. The touch of a fake is an alarm you can trust,
and it cuts the attacker off.

"Deceptrix" is a working name. This is early software, open-source under Apache-2.0.

## The idea

An attacker who gets onto a network has one standing advantage: almost everything they
find is real, so every credential they steal and every host they probe is worth using.
Deceptrix removes that advantage. It fits fake logins, cookies, credentials and hosts to
how a real person and a real network actually look, in numbers large enough to change the
odds, and it watches for any use of one.

Safety does not come from hiding this code. It comes from a per-install secret seed: every
install draws its fakes from fresh randomness, so reading the source tells an attacker
nothing about which records on a given machine are fake. This is the same bargain a cipher
makes, which is why the whole method is public.

## How it works

1. **Survey, then fit.** An agent looks at the stores a person actually uses (browser
   passwords, saved session cookies, Windows Credential Manager) and fits fakes to their
   real pattern of use. Real logins never leave the machine.
2. **Plant.** Each fake is drawn from the per-install seed, recorded once with a controller
   you host, then forgotten. A standard credential thief recovers a fake exactly as it
   would a real one.
3. **Catch the use.** Detection lives where a fake is used, a sign-in page or an identity
   provider, not on the laptop. A stolen fake alarms even when it is used from another
   machine.
4. **Alarm and cut.** A used fake raises one alarm in milliseconds, cuts the machine off,
   and ends the user's sessions. A wrong password on a fake is a softer warning. New
   installs watch and warn until you turn cut-off on, per group, with a release button.

## What is here

The defensive method, end to end:

- `src/world` — collect a metadata-only inventory, then generate fakes that match it.
- `src/decoy` — decoy hosts, their shells and services, the gateway, and the alarm.
- `src/identity` — the laptop pack: fake logins, cookies and credentials, the controller,
  the sign-in decision, and automatic cut-off.
- `src/hunt` — the fake-detector used to test the decoys against themselves.
- `src/score` — the scoring harness for the scale gate.
- `agent/` — the Go agent that surveys and plants on Windows.

## Status, honestly

The scale idea passed its gate in the lab (at a million fakes, a filter that keeps 90% of
real systems still leaves 99.999% fakes). Against unmodified credential thieves, a fake was
used before any real login in every lab run, and the alarm fired in about 1.6 ms. A
scripted month of normal work raised no false alarms. There are no production users yet,
and the numbers are lab results on invented data. A held-out-attacker gate, a fit on a real
laptop, and a two-week soak are still ahead.

## Safety

- Decoys run only on a network you own or have consent for.
- Deceptrix never attacks back. It detects, delays, misleads, and cuts off access.
- The agent keeps no secret an attacker could work the fakes out from, and uninstalling
  leaves the machine as it was.
- Collected data is metadata only: names and dates, never file contents or secrets.

## Running it

Deceptrix is built to be operated by an AI assistant, so most people will run it through
the hoist skill (install the skill, point it at a machine, let it survey, fit, plant, and
self-test). It works with a hosted assistant or a local model; a local model keeps every
decision inside your network. You can also run the steps by hand.

```
pip install -e .            # Python 3.12+
python3 -m pytest -q        # the test suite
```

## License

Apache-2.0. See `LICENSE`.
