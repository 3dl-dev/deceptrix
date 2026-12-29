from dataclasses import replace

import pytest
from conftest import t

from world.check import check


def change(world, collection, id, **values):
    items = getattr(world, collection)
    index = next(i for i, item in enumerate(items) if item.id == id)
    items[index] = replace(items[index], **values)


def codes(world):
    return {(v.code, v.entity_id) for v in check(world)}


def test_consistent_world_has_no_violations(world):
    assert check(world) == []


@pytest.mark.parametrize("collection,id,values", [
    ("services", "s1", {"host_id": "nope"}),
    ("accounts", "a1", {"person_id": "nope"}),
    ("accounts", "a2", {"host_id": "nope"}),
    ("credentials", "c1", {"account_id": "nope"}),
    ("credentials", "c1", {"service_id": "nope"}),
    ("shares", "sh1", {"host_id": "nope"}),
    ("files", "f1", {"host_id": "nope"}),
    ("files", "f1", {"share_id": "nope"}),
    ("files", "f1", {"owner_account_id": "nope"}),
    ("files", "f1", {"mentions": ("nope",)}),
    ("events", "e1", {"host_id": "nope"}),
    ("events", "e1", {"account_id": "nope"}),
    ("events", "e1", {"service_id": "nope"}),
])
def test_missing_reference(world, collection, id, values):
    change(world, collection, id, **values)
    assert ("missing-reference", id) in codes(world)


@pytest.mark.parametrize("collection,id,values", [
    ("people", "p1", {"joined_at": t(2014)}),        # before the company
    ("hosts", "h1", {"created_at": t(2014)}),        # before the company
    ("accounts", "a1", {"created_at": t(2017)}),     # before its person joined
    ("accounts", "a2", {"created_at": t(2018)}),     # local account before its host
    ("services", "s1", {"installed_at": t(2018)}),   # before its host
    ("credentials", "c1", {"created_at": t(2018)}),  # before account and service
    ("shares", "sh1", {"created_at": t(2019)}),      # before its host
    ("files", "f1", {"created_at": t(2018)}),        # before its host
    ("files", "f1", {"created_at": t(2017)}),        # before its owner's account
    ("events", "e1", {"at": t(2018, 6)}),            # login before the host existed
    ("events", "e1", {"at": t(2019, 1, 15)}),        # before the service was installed
])
def test_impossible_order(world, collection, id, values):
    change(world, collection, id, **values)
    assert ("impossible-order", id) in codes(world)


@pytest.mark.parametrize("collection,id,values", [
    ("files", "f1", {"modified_at": t(2028)}),
    ("events", "e1", {"at": t(2028)}),
    ("hosts", "h1", {"created_at": t(2028)}),
    ("files", "f1", {"created_at": t(2028)}),
])
def test_in_the_future(world, collection, id, values):
    change(world, collection, id, **values)
    assert ("in-the-future", id) in codes(world)


def test_activity_after_host_retired(world):
    change(world, "hosts", "h1", retired_at=t(2022))
    assert ("after-retirement", "e1") in codes(world)


def test_duplicate_id(world):
    world.hosts.append(replace(world.hosts[0], hostname="other"))
    assert ("duplicate-id", "h1") in codes(world)


def test_duplicate_hostname_ignores_case(world):
    change(world, "hosts", "h2", hostname="BUILD01")
    assert ("duplicate-hostname", "h2") in codes(world)


@pytest.mark.parametrize("collection,id,values", [
    ("events", "e1", {"account_id": "a2", "host_id": "h2", "service_id": None}),
    ("events", "e1", {"host_id": "h2"}),             # service lives on h1
    ("files", "f1", {"owner_account_id": "a2"}),     # a2 is local to h1
    ("files", "f1", {"host_id": "h1"}),              # share lives on h2
])
def test_wrong_host(world, collection, id, values):
    change(world, collection, id, **values)
    assert ("wrong-host", id) in codes(world)


def test_a_copied_file_may_be_older_than_its_copy(world):
    """Copying keeps the modification time, so real machines are full of these."""
    change(world, "files", "f1", modified_at=t(2016))
    assert check(world) == []
