"""The controller's own certificate. A laptop trusts exactly this key, by its pin, and no authority, so the
controller needs nothing from the customer's certificate system to talk to its agents."""
import hashlib
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

LASTS = timedelta(days=3650)


def certificate(folder, host):
    """(certificate, key) file paths, made on first use and kept after that: a new key would strand every
    laptop. host: the name laptops reach the controller by."""
    folder = Path(folder)
    cert, key = folder / "cert.pem", folder / "key.pem"
    if not (cert.exists() and key.exists()):
        folder.mkdir(parents=True, exist_ok=True)
        private = ec.generate_private_key(ec.SECP256R1())
        name, now = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]), datetime.now(timezone.utc)
        made = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + LASTS)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
                .sign(private, hashes.SHA256()))
        with open(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as out:
            out.write(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
        cert.write_bytes(made.public_bytes(serialization.Encoding.PEM))
    return cert, key


def pin(cert):
    """What the agent checks: SHA-256, in hex, of the certificate's public key (its DER SubjectPublicKeyInfo).
    The key and not the whole certificate, so the certificate can be renewed."""
    public = x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key()
    return hashlib.sha256(public.public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
