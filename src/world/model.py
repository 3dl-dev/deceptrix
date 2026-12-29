"""Entity model for a world, real or fake. The host is the unit that gets counted and scored."""
import json
from dataclasses import asdict, dataclass, fields, replace
from datetime import datetime
from typing import get_args, get_origin, get_type_hints


@dataclass(frozen=True)
class Organization:
    name: str
    domain: str
    founded_at: datetime


@dataclass(frozen=True)
class Person:
    id: str
    name: str
    department: str
    joined_at: datetime


@dataclass(frozen=True)
class Host:
    id: str
    hostname: str
    os: str
    role: str
    department: str
    created_at: datetime
    owner_person_id: str | None = None
    retired_at: datetime | None = None
    kernel: str = ""        # `uname -r`, e.g. 6.8.0-51-generic; "" if not collected
    kernel_build: str = ""  # `uname -v`, e.g. #52-Ubuntu SMP ...; "" if not collected


@dataclass(frozen=True)
class Service:
    id: str
    host_id: str
    name: str
    version: str
    port: int
    installed_at: datetime


@dataclass(frozen=True)
class Account:
    """Local to a host when host_id is set, otherwise a domain account."""
    id: str
    username: str
    created_at: datetime
    person_id: str | None = None
    host_id: str | None = None


@dataclass(frozen=True)
class Credential:
    """That an account can open a service. Never holds a secret."""
    id: str
    account_id: str
    service_id: str
    kind: str
    created_at: datetime


@dataclass(frozen=True)
class Share:
    id: str
    host_id: str
    name: str
    created_at: datetime


@dataclass(frozen=True)
class File:
    id: str
    host_id: str
    path: str
    owner_account_id: str
    created_at: datetime
    modified_at: datetime
    share_id: str | None = None
    mentions: tuple[str, ...] = ()


@dataclass(frozen=True)
class Event:
    id: str
    kind: str
    at: datetime
    host_id: str
    account_id: str | None = None
    service_id: str | None = None


@dataclass
class World:
    organization: Organization
    as_of: datetime
    people: list[Person]
    hosts: list[Host]
    services: list[Service]
    accounts: list[Account]
    credentials: list[Credential]
    shares: list[Share]
    files: list[File]
    events: list[Event]

    def only(self, index: int) -> "World":
        """The part of this world belonging to host h<index>."""
        host = f"h{index}"
        return replace(self, hosts=[h for h in self.hosts if h.id == host], **{
            name: [x for x in getattr(self, name) if x.id.startswith(host + "-")]
            for name in ("services", "accounts", "credentials", "shares", "files", "events")})


def to_json(world: World) -> str:
    return json.dumps(asdict(world), default=datetime.isoformat, indent=1)


def _build(cls, data: dict):
    hints = get_type_hints(cls)
    values = {}
    for field in fields(cls):
        if field.name not in data:
            continue
        value, hint = data[field.name], hints[field.name]
        if value is not None:
            if hint is datetime or datetime in get_args(hint):
                value = datetime.fromisoformat(value)
            elif get_origin(hint) is tuple:
                value = tuple(value)
            elif get_origin(hint) is list:
                value = [_build(get_args(hint)[0], item) for item in value]
            elif hint is Organization:
                value = _build(Organization, value)
        values[field.name] = value
    return cls(**values)


def from_json(text: str) -> World:
    return _build(World, json.loads(text))
