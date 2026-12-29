from datetime import datetime, timezone

import pytest

from world import model as m


def t(year, month=1, day=1):
    return datetime(year, month, day, tzinfo=timezone.utc)


@pytest.fixture
def world():
    """A small world with no contradictions."""
    return m.World(
        organization=m.Organization(name="Acme", domain="acme.test", founded_at=t(2015)),
        as_of=t(2027),
        people=[m.Person(id="p1", name="Ana Ruiz", department="eng", joined_at=t(2018))],
        hosts=[
            m.Host(id="h1", hostname="build01", os="ubuntu-22.04", role="server",
                   department="eng", created_at=t(2019)),
            m.Host(id="h2", hostname="files01", os="windows-2019", role="server",
                   department="eng", created_at=t(2020)),
        ],
        services=[
            m.Service(id="s1", host_id="h1", name="sshd", version="8.9", port=22,
                      installed_at=t(2019, 2)),
        ],
        accounts=[
            m.Account(id="a1", username="aruiz", created_at=t(2018, 2), person_id="p1"),
            m.Account(id="a2", username="root", created_at=t(2019), host_id="h1"),
        ],
        credentials=[
            m.Credential(id="c1", account_id="a1", service_id="s1", kind="ssh-key",
                         created_at=t(2019, 3)),
        ],
        shares=[m.Share(id="sh1", host_id="h2", name="projects", created_at=t(2020, 2))],
        files=[
            m.File(id="f1", host_id="h2", share_id="sh1", path="/projects/notes.txt",
                   owner_account_id="a1", created_at=t(2021), modified_at=t(2022),
                   mentions=("h1",)),
        ],
        events=[
            m.Event(id="e1", kind="login", at=t(2023), host_id="h1", account_id="a1",
                    service_id="s1"),
        ],
    )
