# Deceptrix

Deceptrix plants believable fake logins, cookies and machines around the real ones, so that an
intruder uses a fake early and gives themselves away.

**You can't protect a network with it yet.** What you can run today is a self-test and a demo on
one machine, using invented data. The first release that protects a real laptop is being built.

"Deceptrix" is a working name. The code is open source under Apache-2.0.

## What works, and what is planned

| | Status |
| --- | --- |
| Self-test: plants invented fakes, uses one, checks the alarm, the recorded cut and the clean-up | **Works today** |
| Decoy login sites on your own machine: a fake login raises an alarm, a real one doesn't | **Works today**, on `127.0.0.1` only |
| Side-by-side demo of an attack with and without fakes | **Works today**, a simulation |
| Survey of a Windows Edge profile: counts what a thief would find, reads out no names or secrets | **Works today**, if you build the agent yourself: see below |
| Installing on a laptop, planting fakes there, and removing them | Planned for release 1, by plain script or AI assistant. Parts of it have run in our lab |
| Alerts by email, chat, webhook and syslog | Planned for release 1 |
| A drill that proves your install works | Planned for release 1 |
| Cutting off a laptop or an account automatically, by group, with release and expiry | Planned for release 2 |
| A local AI model running it day to day | Planned for release 2 |
| Decoy machines on your network, fake domain accounts, links to your security tools | Planned for release 3 |
| Fake portals and subdomains on the outside | Planned for release 4 |

Not planned for any of these releases: Chrome, Firefox and Mac laptops.

## Try it

You need Python 3.12 or newer. The commands use invented data, stay on your machine once installed,
need no administrator rights and never ask for a real password.

```
git clone https://github.com/3dl-dev/deceptrix && cd deceptrix
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
python3 -m identity.selftest --plant-use-detect --real-login-no-alarm --plant-use-cut --residue-clean
python3 tools/demo/run_demo.py
```

The self-test prints four `PASS` lines. The "cut" in it is a decision written to a log: no
machine or account is touched. [`dist/README.md`](dist/README.md) shows the other commands and how
to have an AI assistant run the self-test for you as a skill.

To remove it, delete the folder.

To count what a thief would find in an Edge profile, build the agent with Go 1.26 or newer, copy it
to the Windows laptop, close Edge, and run it there as the person who uses that profile. It prints counts
only. While Edge is open it stops with "unable to open database file", because Edge locks its cookies.

```
cd agent && GOOS=windows GOARCH=amd64 go build -o agent.exe ./cmd/agent
.\agent.exe -profile "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default"     # on the laptop, in PowerShell
```

## What release 1 will need

A Linux machine you own to run the controller, Windows laptops whose users keep logins in Edge, DNS
records and a certificate for the decoy sites, and somewhere to send alerts. It won't
ask for real passwords. The decoy sites are meant to be reachable from inside your network only, so a
fake tried from outside it won't raise an alarm.

There are no dates yet for any release.

## The idea

Almost everything an attacker finds on a network is real, so every stolen login is worth trying.
Deceptrix changes that. It fits fakes to how a person or a network looks, in numbers large enough
to change the odds, and watches for any use of one.

Publishing the code doesn't give the fakes away. Each install draws its own from a secret of its
own, so reading the source doesn't tell anyone which logins on a given laptop are fake.

The design has four steps:

1. **Survey and fit.** An agent looks at how a person uses saved passwords, cookies and Windows
   Credential Manager, and fits fakes to that pattern. Real logins stay on the machine.
2. **Plant.** The agent records each fake with a controller you host, plants it, and keeps no list.
3. **Catch the use.** The alarm is at the sign-in page where a fake is used, so it also works when
   the thief is on another machine.
4. **Cut off.** You choose, group by group, whether an alarm only warns or also cuts access.

## What we have measured

These are our own results. Logins and people in them are invented. Nobody uses Deceptrix in production.

| Test | Result | How |
| --- | --- | --- |
| A thief tries stolen logins one by one | A fake was used before any real login in 60 of 60 runs | Lab, attacker scripted by us |
| Time from using a fake to the alarm | About 1.6 ms | Lab |
| **A script trying logins with no pause** | **A cut that takes 1 second came too late in 10 of 10 runs** | Lab alarm, modelled cut |
| The same with 2 seconds between tries | The 1-second cut came in time in 10 of 10 runs | Lab alarm, modelled cut |
| **A thief goes straight to the account already signed in** | **No fake was touched, no alarm, in 10 of 10 runs** | Lab, attacker scripted by us |
| Unmodified HackBrowserData reads saved Edge logins | It took all 105: 100 fakes and 5 ordinary ones | Lab |
| Unmodified LaZagne reads Credential Manager | It took the fake in 5 of 5 runs | Lab |
| Our strongest filter hunts for fakes, keeping 90% of real machines | Fakes were over 99.9% of what was left at 1 million fakes, 94.5% at 5,000 and 63.4% at 500 | Simulation on 12 machines: names, dates and versions from 7 of our own, and 5 invented. **The fakes listed every service of the machine they copied; the decoy machines in this repository don't** |
| A month of scripted normal work | No false alarms | Simulation |

**The decoy machines in this repository hide far worse than that simulation.** They offer only SSH and a web server. In a later check with fakes like those,
on the machines we develop with, only about 1% of what our filter kept at 500 fakes was fake, and 7 to 15% at 5,000. They are planned for release 3.

A company would have hundreds or thousands of fakes, not a million, and at 500 the filter still
removes most of them. That is the result we most need to improve. The login tests used 100 fakes on
one laptop.

## Safety

- Run decoys only on a network you own or have permission to use.
- Deceptrix never attacks back. It is built to detect, delay, mislead and cut off access.
- It collects names, dates and counts, never passwords or file contents.

## What is here

- `src/identity`: fake logins and cookies, the controller, the sign-in decision
- `src/decoy`: decoy machines, their shells and services, the alarm
- `src/world`: collects an inventory and generates fakes to match it
- `src/hunt`, `src/score`: the filters that hunt for our fakes, and the scoring
- `agent/`: the Windows agent, in Go

`python3 -m pytest -q` runs the tests (`pip install pytest` first).

## License

Apache-2.0. See `LICENSE`.
