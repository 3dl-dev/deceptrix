"""The Windows Credential Manager plant (store two), for the lab. Maps one login to a Win32 GENERIC
credential and writes it with CredWrite, the way laptop.write_profile plants the browser profile; also
reads one back (the check) and deletes named ones (remove).

Runs on the lab laptop as the user. The Win32 calls sit behind `backend` so the field mapping is tested
off-Windows; `Win32Backend` wraps pywin32's win32cred for the real run. This is the lab plant, not the Go
agent of Round 3.

CredWrite ignores the CREDENTIAL.LastWritten field -- Windows stamps the write with the current time. So
the plant cannot set last_written here, yet CONTRACTS needs it to be the creation date (never "now"), or
the fakes read as one fresh cluster. `wanted_written` exposes the value a post-write patch must apply;
whether and how the Vault timestamp can be patched live is a lab question (the Credential Manager analogue
of K3's browser-date patch), raised for session A's lab run.
"""
from .stores import credential_manager_entry

GENERIC = 1                                         # CRED_TYPE_GENERIC
PERSIST = {"SESSION": 1, "LOCAL_MACHINE": 2, "ENTERPRISE": 3}


def _credential(saved):
    """The win32cred dict for one login. The password is the credential blob, UTF-16LE as Windows keeps a
    GENERIC secret. LastWritten is left out on purpose: CredWrite would ignore it anyway (see module doc)."""
    spec = credential_manager_entry(saved)
    return {"Type": GENERIC, "TargetName": spec["target"], "UserName": spec["username"],
            "CredentialBlob": saved.password.encode("utf-16-le"), "Persist": PERSIST[spec["persist"]]}


def wanted_written(saved):
    """What the entry's LastWritten should become once the Vault timestamp can be patched: the creation
    date for a never-used login, the last login otherwise -- never the moment of planting."""
    return credential_manager_entry(saved)["last_written"]


def plant(saved_list, backend):
    """Write each login as a Credential Manager entry."""
    for saved in saved_list:
        backend.write(_credential(saved))


def read(target, backend):
    """The check: read one planted entry back (raises if absent)."""
    return backend.read(target, GENERIC)


def remove(targets, backend):
    """Delete the named entries (by target host)."""
    for target in targets:
        backend.delete(target, GENERIC)


class Win32Backend:
    """The real backend for the lab laptop. Imports win32cred lazily so this module loads off-Windows."""

    def __init__(self):
        import win32cred                            # pywin32, present on the lab laptop only
        self._cred = win32cred

    def write(self, cred):
        self._cred.CredWrite(cred, 0)

    def read(self, target, type):
        return self._cred.CredRead(target, type, 0)

    def delete(self, target, type):
        self._cred.CredDelete(target, type, 0)

    def enumerate(self, flt=None):
        return self._cred.CredEnumerate(flt, 0)
