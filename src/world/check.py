"""Finds contradictions in a generated world."""
from dataclasses import dataclass

from .model import World


@dataclass(frozen=True)
class Violation:
    code: str
    entity_id: str
    detail: str


def check(world: World) -> list[Violation]:
    found: list[Violation] = []

    def report(code, entity, detail):
        found.append(Violation(code, entity.id, detail))

    everything = [
        *world.people, *world.hosts, *world.services, *world.accounts,
        *world.credentials, *world.shares, *world.files, *world.events,
    ]
    seen = set()
    for entity in everything:
        if entity.id in seen:
            report("duplicate-id", entity, "id used twice")
        seen.add(entity.id)

    names = set()
    for host in world.hosts:
        if host.hostname.lower() in names:
            report("duplicate-hostname", host, host.hostname)
        names.add(host.hostname.lower())

    people = {x.id: x for x in world.people}
    hosts = {x.id: x for x in world.hosts}
    services = {x.id: x for x in world.services}
    accounts = {x.id: x for x in world.accounts}
    shares = {x.id: x for x in world.shares}

    def ref(entity, field, table):
        key = getattr(entity, field)
        if key is None:
            return None
        if key not in table:
            report("missing-reference", entity, f"{field}={key}")
        return table.get(key)

    def not_before(entity, at, earlier, what):
        if earlier is not None and at < earlier:
            report("impossible-order", entity, f"earlier than {what}")

    def not_future(entity, at):
        if at > world.as_of:
            report("in-the-future", entity, at.isoformat())

    def on_host(entity, host_id, other, what):
        """other is tied to a host; it must be the same one."""
        if other is not None and other.host_id is not None and other.host_id != host_id:
            report("wrong-host", entity, f"{what} belongs to {other.host_id}")

    def alive(entity, host, at):
        if host is not None and host.retired_at is not None and at > host.retired_at:
            report("after-retirement", entity, f"{host.id} was retired")

    founded = world.organization.founded_at

    for person in world.people:
        not_before(person, person.joined_at, founded, "company founding")
        not_future(person, person.joined_at)

    for host in world.hosts:
        ref(host, "owner_person_id", people)
        not_before(host, host.created_at, founded, "company founding")
        not_future(host, host.created_at)

    for service in world.services:
        host = ref(service, "host_id", hosts)
        not_before(service, service.installed_at, host and host.created_at, "its host")
        not_future(service, service.installed_at)

    for account in world.accounts:
        person = ref(account, "person_id", people)
        host = ref(account, "host_id", hosts)
        not_before(account, account.created_at, founded, "company founding")
        not_before(account, account.created_at, person and person.joined_at, "its person joining")
        not_before(account, account.created_at, host and host.created_at, "its host")
        not_future(account, account.created_at)

    for credential in world.credentials:
        account = ref(credential, "account_id", accounts)
        service = ref(credential, "service_id", services)
        not_before(credential, credential.created_at, account and account.created_at, "its account")
        not_before(credential, credential.created_at, service and service.installed_at, "its service")
        not_future(credential, credential.created_at)
        if service is not None:
            on_host(credential, service.host_id, account, "account")

    for share in world.shares:
        host = ref(share, "host_id", hosts)
        not_before(share, share.created_at, host and host.created_at, "its host")
        not_future(share, share.created_at)

    for file in world.files:
        host = ref(file, "host_id", hosts)
        share = ref(file, "share_id", shares)
        owner = ref(file, "owner_account_id", accounts)
        for mentioned in file.mentions:
            if mentioned not in seen:
                report("missing-reference", file, f"mentions={mentioned}")
        not_before(file, file.created_at, host and host.created_at, "its host")
        not_before(file, file.created_at, owner and owner.created_at, "its owner's account")
        # Modified before created is normal: copying keeps the modification time.
        not_future(file, file.created_at)
        not_future(file, file.modified_at)
        on_host(file, file.host_id, share, "share")
        on_host(file, file.host_id, owner, "owner")
        alive(file, host, max(file.created_at, file.modified_at))

    for event in world.events:
        host = ref(event, "host_id", hosts)
        account = ref(event, "account_id", accounts)
        service = ref(event, "service_id", services)
        not_before(event, event.at, host and host.created_at, "its host")
        not_before(event, event.at, account and account.created_at, "its account")
        not_before(event, event.at, service and service.installed_at, "its service")
        not_future(event, event.at)
        on_host(event, event.host_id, account, "account")
        on_host(event, event.host_id, service, "service")
        alive(event, host, event.at)

    return found
