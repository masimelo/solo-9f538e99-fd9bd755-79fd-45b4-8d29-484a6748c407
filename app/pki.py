"""Local certificate authority for the drill devices.

The CA is created once on the shared data volume:

    <PKI_DIR>/ca.key         CA private key (PEM, 0600)
    <PKI_DIR>/ca.crt         CA certificate (PEM)
    <PKI_DIR>/server.key     DoT server key (PEM, 0600)
    <PKI_DIR>/server.crt     DoT server certificate (SAN: DNS:resolver, localhost)
    <PKI_DIR>/<device>.key   per-device client key (PEM, 0600)
    <PKI_DIR>/<device>.crt   per-device client certificate (fingerprint in DB)

Each drill device gets its own client certificate signed by the CA.  The
resolver requires mutual TLS and only accepts a client certificate whose
SHA-256 fingerprint belongs to an *active* row in the devices table, so
decommissioning a device is a database state change -- independent of whether
the device (or its key) still exists.
"""
from __future__ import annotations

import contextlib
import datetime as _dt
import hashlib
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import common

_SERVER_NAME = os.environ.get("DOT_SERVER_NAME", "resolver")
_CA_DAYS = 3650
_LEAF_DAYS = 825


@contextlib.contextmanager
def _locked():
    """Serialise PKI creation between the resolver and web containers."""
    import fcntl
    os.makedirs(common.PKI_DIR, exist_ok=True)
    path = os.path.join(common.PKI_DIR, ".lock")
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _path(name: str) -> str:
    return os.path.join(common.PKI_DIR, name)


def ca_cert_path() -> str:
    return _path("ca.crt")


def _write(path: str, data: bytes, private: bool = False) -> None:
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    if private:
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _pem_key(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _load(path: str) -> x509.Certificate:
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())


def _ca() -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    """Return the CA, creating it if the data volume is fresh."""
    os.makedirs(common.PKI_DIR, exist_ok=True)
    crt, key = _path("ca.crt"), _path("ca.key")
    if os.path.exists(crt) and os.path.exists(key):
        with open(key, "rb") as f:
            return _load(crt), serialization.load_pem_private_key(f.read(), None)

    with _locked():
        if os.path.exists(crt) and os.path.exists(key):  # created by the peer
            with open(key, "rb") as f:
                return _load(crt), serialization.load_pem_private_key(f.read(), None)
        ca_key = _key()
        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Drill Local CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DNS Duty Drills"),
        ])
        now = _now()
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(minutes=5))
            .not_valid_after(now + _dt.timedelta(days=_CA_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, key_cert_sign=True, crl_sign=True,
                    content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )
        _write(crt, cert.public_bytes(serialization.Encoding.PEM))
        _write(key, _pem_key(ca_key), private=True)
        return cert, ca_key


def ensure_server_cert() -> tuple[str, str]:
    crt, key = _path("server.crt"), _path("server.key")
    if os.path.exists(crt) and os.path.exists(key):
        server = _load(crt)
        # Rotate a server certificate that was not signed by this CA (e.g. the
        # data volume was partly reset).
        try:
            ok = server.issuer == _ca()[0].subject
        except Exception:
            ok = False
        if ok:
            return crt, key
        os.remove(crt)
        os.remove(key)
    ca_cert, ca_key = _ca()
    now = _now()
    server_key = _key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, _SERVER_NAME),
        ]))
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=_LEAF_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(_SERVER_NAME),
                x509.DNSName("localhost"),
                x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    _write(crt, cert.public_bytes(serialization.Encoding.PEM))
    _write(key, _pem_key(server_key), private=True)
    return crt, key


def issue_device_cert(name: str) -> tuple[str, str]:
    """Issue (or re-issue) a client certificate for a drill device.

    Returns (cert_path, key_path).  The caller stores the fingerprint in the
    devices table.  Re-issuing picks a fresh key and serial each time.
    """
    ca_cert, ca_key = _ca()
    key = _key()
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DNS Duty Drills"),
        ]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=_LEAF_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    crt, kpath = _path(f"{name}.crt"), _path(f"{name}.key")
    _write(crt, cert.public_bytes(serialization.Encoding.PEM))
    _write(kpath, _pem_key(key), private=True)
    common.upsert_device(name, format(cert.serial_number, "x"), fingerprint(cert))
    return crt, kpath


def ensure_devices() -> None:
    """Make sure both drill devices hold a certificate (CA issued locally)."""
    _ca()
    for name in common.DEVICES:
        crt, key = _path(f"{name}.crt"), _path(f"{name}.key")
        row = common.get_device(name)
        if os.path.exists(crt) and os.path.exists(key):
            cert = _load(crt)
            if row is None or row["fingerprint"] != fingerprint(cert):
                # Certificate on disk but unknown to the state plane: register
                # it.  register_device() preserves the revoked state of an
                # existing row, so a restart can never re-authorise a device.
                common.register_device(name, format(cert.serial_number, "x"),
                                       fingerprint(cert))
            continue
        issue_device_cert(name)
