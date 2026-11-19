"""DoT (DNS over TLS) client used by the drill devices.

Mutual TLS: the client presents the device certificate issued by the local CA
and verifies the resolver's certificate against that same CA.  One connection
can carry several length-prefixed DNS messages (RFC 7858 framing), which is
what the console relies on to prove that a decommissioned device's *existing*
connection is torn down, not just that new connections are refused.
"""
from __future__ import annotations

import os
import socket
import ssl

from dnslib import DNSRecord

from . import common


class DotClosed(Exception):
    """The peer closed the connection (possibly mid-query)."""


def ca_cert_path() -> str:
    return os.path.join(common.PKI_DIR, "ca.crt")


def device_paths(name: str) -> tuple[str, str]:
    return (os.path.join(common.PKI_DIR, f"{name}.crt"),
            os.path.join(common.PKI_DIR, f"{name}.key"))


def connect(name: str, host: str = "127.0.0.1", port: int | None = None,
            timeout: float = 5.0, client_cert: tuple[str, str] | None = None,
            check_hostname: bool = True, use_ca: bool = True) -> ssl.SSLSocket:
    """Open an mTLS DoT connection as `name` and return the socket."""
    crt, key = client_cert or device_paths(name)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2  # mTLS server cert check in handshake
    ctx.check_hostname = check_hostname
    if check_hostname:
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.verify_mode = ssl.CERT_NONE
    if use_ca:
        ctx.load_verify_locations(ca_cert_path())
    ctx.load_cert_chain(crt, key)
    salt = socket.create_connection((host, port or common.DOT_PORT), timeout)
    try:
        return ctx.wrap_socket(salt, server_hostname=host if check_hostname else None)
    except Exception:
        salt.close()
        raise


def _read_exact(sock: ssl.SSLSocket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise DotClosed("connection closed by resolver")
        buf += chunk
    return buf


def send_one(sock: ssl.SSLSocket, query: DNSRecord, timeout: float | None = None) -> DNSRecord:
    """Send one DNS query on an open DoT connection and read one answer."""
    if timeout is not None:
        sock.settimeout(timeout)
    data = query.pack()
    sock.sendall(len(data).to_bytes(2, "big") + data)
    n = int.from_bytes(_read_exact(sock, 2), "big")
    return DNSRecord.parse(_read_exact(sock, n))


def query(name: str, qname: str, qtype: str = "A",
          host: str = "127.0.0.1", port: int | None = None,
          timeout: float = 5.0, **kw) -> DNSRecord:
    """One-shot query over a fresh mTLS DoT connection."""
    sock = connect(name, host, port, timeout, **kw)
    try:
        return send_one(sock, DNSRecord.question(qname, qtype), timeout)
    finally:
        try:
            sock.close()
        except OSError:
            pass
