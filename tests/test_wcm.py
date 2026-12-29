"""The Credential Manager lab-plant (store two): maps one login to a Win32 GENERIC credential and plants
it with CredWrite, the way write_profile plants the browser. The Win32 calls sit behind a backend, so the
mapping is tested here off-Windows; the real win32cred backend runs on the lab laptop as the user.
"""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from identity import wcm
from identity.records import Record
from identity.stores import credential_manager_entry

NOW = datetime(2026, 12, 28, 20, tzinfo=timezone.utc)


def _saved(host="shop.corp.internal", user="ana.ruiz", password="hunter2zzz", times=0, visits=None):
    rec = Record(host, NOW - timedelta(days=120), NOW - timedelta(days=120 if times == 0 else 2), times)
    return SimpleNamespace(site=SimpleNamespace(host=host), user=user, password=password,
                           record=rec, visits=visits or [])


class FakeVault:
    """Stands in for win32cred: records what CredWrite/CredRead/CredDelete would do."""
    def __init__(self):
        self.store = {}

    def write(self, cred):
        self.store[(cred["TargetName"], cred["Type"])] = dict(cred)

    def read(self, target, type):
        return self.store[(target, type)]

    def delete(self, target, type):
        del self.store[(target, type)]

    def enumerate(self, flt=None):
        return list(self.store.values())


def test_plant_writes_a_generic_local_machine_entry_matching_the_store_spec():
    s = _saved()
    vault = FakeVault()
    wcm.plant([s], vault)
    cred = vault.read(s.site.host, wcm.GENERIC)
    spec = credential_manager_entry(s)
    assert cred["TargetName"] == spec["target"]
    assert cred["UserName"] == spec["username"]
    assert cred["Type"] == wcm.GENERIC                       # CRED_TYPE_GENERIC
    assert cred["Persist"] == wcm.PERSIST["LOCAL_MACHINE"]   # survives logoff, like a real saved secret


def test_the_password_is_the_blob_and_round_trips():
    s = _saved(password="p@ss W0rd \u00e9")                  # non-ascii, spaces
    vault = FakeVault()
    wcm.plant([s], vault)
    blob = vault.read(s.site.host, wcm.GENERIC)["CredentialBlob"]
    assert isinstance(blob, bytes)
    assert blob.decode("utf-16-le") == s.password            # how Windows stores a GENERIC secret


def test_check_reads_the_planted_login_back():
    s = _saved()
    vault = FakeVault()
    wcm.plant([s], vault)
    got = wcm.read(s.site.host, vault)
    assert got["UserName"] == s.user and got["CredentialBlob"].decode("utf-16-le") == s.password


def test_remove_deletes_only_the_named_targets():
    a, b = _saved(host="a.corp.internal"), _saved(host="b.corp.internal")
    vault = FakeVault()
    wcm.plant([a, b], vault)
    wcm.remove([a.site.host], vault)
    with pytest.raises(KeyError):
        vault.read(a.site.host, wcm.GENERIC)
    assert vault.read(b.site.host, wcm.GENERIC)["TargetName"] == b.site.host


def test_a_whole_plan_plants_consistently_across_all_three_stores():
    # The believability a skeptic attacker tests: for every login on the laptop, the browser, Credential
    # Manager and the domain account name the same login, secret and usage -- no vessel disagrees.
    from identity.laptop import plan
    from identity.stores import canonical, domain_account
    words = ["invoice", "supplier", "audit", "shipment", "payroll", "budget", "contract", "ledger"]
    p = plan(8, 40, "corp.internal", "ana.keller", "LT-1", words, b"stores-wcm", NOW)
    vault = FakeVault()
    wcm.plant(p.saved, vault)
    assert len(vault.store) == len(p.saved)                      # one entry per login, hosts unique
    for s in p.saved:
        c = canonical(s)
        cred = vault.read(s.site.host, wcm.GENERIC)
        acct = domain_account(s, "corp.internal")
        assert cred["TargetName"] == c["service"] == s.site.host
        assert cred["UserName"] == c["user"]
        assert cred["CredentialBlob"].decode("utf-16-le") == c["password"]
        assert acct["upn"] == f"{acct['sam']}@corp.internal"
        if c["times_used"] == 0:                                 # never used reads never-used everywhere
            assert wcm.wanted_written(s) == c["created_at"]
            assert acct["logon_count"] == 0 and acct["last_logon"] is None


def test_last_written_wanted_is_the_creation_date_never_now():
    # CredWrite ignores LastWritten (Windows stamps "now"), so the plant does NOT send it in the credential;
    # it exposes the wanted value for a post-write patch, which must be the creation date for a never-used
    # login -- never "now" -- or the fakes show up as a fresh cluster (CONTRACTS).
    s = _saved(times=0)
    vault = FakeVault()
    wcm.plant([s], vault)
    assert "LastWritten" not in vault.read(s.site.host, wcm.GENERIC)
    assert wcm.wanted_written(s) == s.record.created_at
    assert wcm.wanted_written(s) != NOW
