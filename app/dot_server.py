"""DNS-over-TLS front end for the resolver (mutual TLS, RFC 7858 framing).

Only drill devices holding a certificate issued by the local CA may use it,
and only while that certificate is *active* in the devices table.  A single
TLS connection may carry any number of length-prefixed queries; answers are
returned in order on the same connection.

Revocation is enforced here and nowhere else:

  * every query re-checks the device row, so a revoked certificate can never
    get a new answer even on an already-established connection;
  * the resolver watches revoke_events; when a revocation appears it closes
    every live connection held by that device and only then writes acked_at.
    The console reports success only once that ack exists, so a successful
    revocation always means "old connections closed, new ones refused";
  * a connection that is already performing an upstream fetch when the
    revocation lands is abandoned: the in-flight reply is discarded and not
    written to the socket (and the cache is left untouched), so a query that
    was outstanding at revocation time never gets its answer.

A missing/failed revocation write leaves the device active; nothing in this
module tears connections down unless a committed revoked row is visible.
"""
from __future__ import annotations

import hashlib
import socket
import ssl
import threading
import time
import traceback

from dnslib import RCODE, DNSRecord

from . import common, resolver
from .resolver import _reply, _same_name, resolve_a

# Per-connection state kept so revocation can kill a connection from another
# thread even while it is blocked reading the socket.
_LOCK = threading.Lock()
_CONNS: dict[int, dict] = {}
_NEXT_ID = 0

_POLL = 0.25          # revoke-event poll interval (s)
_MAX_MSG = 65535


class Revoked(Exception):
    """The device's authorisation disappeared while handling its query."""


def _peer(addr) -> str:
    return f"{addr[0]}:{addr[1]}" if addr else "?"


def _shutdown(sock) -> None:
    # Unblocks a worker parked in recv(); a worker parked in an upstream fetch
    # is unblocked by its cancel event (see _kill_device).
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _kill_device(name: str) -> int:
    with _LOCK:
        doomed = [(cid, st) for cid, st in _CONNS.items() if st["device"] == name]
        for _cid, st in doomed:
            cancel = st.get("cancel")
            if cancel is not None:
                cancel.set()
        for _cid, st in doomed:
            _CONNS.pop(_cid, None)
    for _cid, st in doomed:
        _shutdown(st["sock"])
    return len(doomed)


def _watch_revocations() -> None:
    """Reap revoke events: close the device's live connections, then ack."""
    while True:
        try:
            for ev in common.pending_revoke_events():
                name = ev["name"]
                n = _kill_device(name)   # sets cancel flags, then shuts sockets
                common.ack_revoke_event(ev["id"])
                common.log_dot(name, None, "revoked",
                               f"closed {n} live connection(s) for {name}")
        except Exception:
            # A failed DB read/ack is retried on the next tick; connections are
            # already closed and every query path still re-checks the row, so
            # the device cannot be served again either way.
            pass
        time.sleep(_POLL)


def _authorize(fingerprint: str) -> dict | None:
    """Return the device row if this certificate fingerprint is active."""
    row = common.get_device_by_fingerprint(fingerprint)
    if row is None:
        common.log_dot(None, None, "rejected", f"unknown client certificate {fingerprint[:16]}…")
        return None
    if row["status"] != "active":
        common.log_dot(row["name"], None, "rejected",
                       f"certificate revoked ({row['name']})")
        return None
    return row


def _recv_exact(sock, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except (socket.timeout, ssl.SSLWantReadError):
            return None
        except OSError:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


def _answer(data: bytes, name: str, cancel: threading.Event) -> bytes:
    """Resolve one query; refuse if the device was revoked mid-flight."""
    try:
        query = DNSRecord.parse(data)
    except Exception:
        return b""
    qname = str(query.q.qname)
    try:
        if not _same_name(query.q.qname, common.FQDN):
            rep = _reply(query, RCODE.REFUSED, [], "none", "out-of-scope")
        else:
            # The scope lets the resolver abandon an outstanding upstream fetch
            # (and skip cache writes) the moment the device is decommissioned.
            resolver.ACTIVE_SCOPE.cancel = (cancel,)
            try:
                rep, _source, _detail = resolve_a(query)
            finally:
                resolver.ACTIVE_SCOPE.cancel = None
            if cancel.is_set():
                raise Revoked()
        if _revoked(name):
            raise Revoked()
        return rep.pack()
    except resolver._Cancelled:
        # The in-flight upstream fetch was abandoned because the device was
        # decommissioned: the answer is discarded, never written.
        common.log_dot(name, None, "discarded",
                       f"reply for {qname} dropped: device revoked mid-query")
        raise Revoked()
    except Revoked:
        common.log_dot(name, None, "discarded",
                       f"reply for {qname} dropped: device revoked mid-query")
        raise
    except Exception:
        common.log_dot(name, None, "error",
                       f"{qname}: {traceback.format_exc(limit=2)}")
        raise


def _register_cancel(cid: int) -> threading.Event:
    ev = threading.Event()
    with _LOCK:
        st = _CONNS.get(cid)
        if st is not None:
            st["cancel"] = ev
    return ev


def _unregister_cancel(cid: int) -> None:
    with _LOCK:
        st = _CONNS.get(cid)
        if st is not None:
            st["cancel"] = None


def _revoked(name: str) -> bool:
    row = common.get_device(name)
    if row is None or row["status"] != "active":
        return True
    return False


def _serve(sock: ssl.SSLSocket, addr, device: dict) -> None:
    global _NEXT_ID
    name = device["name"]
    with _LOCK:
        _NEXT_ID += 1
        cid = _NEXT_ID
        _CONNS[cid] = {"sock": sock, "device": name, "peer": _peer(addr)}
    common.log_dot(name, _peer(addr), "connected",
                   f"mTLS ok, serial={device['serial']}")
    try:
        sock.settimeout(common.DOT_IDLE_TIMEOUT)
        while True:
            if _revoked(name):
                raise Revoked()
            hdr = _recv_exact(sock, 2)
            if hdr is None:
                break
            n = int.from_bytes(hdr, "big")
            if n == 0 or n > _MAX_MSG:
                break
            data = _recv_exact(sock, n)
            if data is None:
                break
            # Re-check right after the query arrives: if the revocation was
            # committed before this point, the query is never resolved.
            if _revoked(name):
                common.log_dot(name, _peer(addr), "discarded",
                               "query received after revocation")
                raise Revoked()
            cancel = _register_cancel(cid)
            try:
                out = _answer(data, name, cancel)
            finally:
                cancel.set()   # no in-flight work left for this connection
                _unregister_cancel(cid)
            if not out:
                continue
            sock.sendall(len(out).to_bytes(2, "big") + out)
            common.log_dot(name, _peer(addr), "reply",
                           f"{len(out)}B answer on a multi-query connection")
    except Revoked:
        pass
    except (ssl.SSLError, OSError):
        pass
    except Exception:
        common.log_dot(name, _peer(addr), "error", traceback.format_exc(limit=2))
    finally:
        with _LOCK:
            _CONNS.pop(cid, None)
        try:
            sock.close()
        except OSError:
            pass
        common.log_dot(name, _peer(addr), "closed", "connection closed")


def _client_fingerprint(sock: ssl.SSLSocket) -> str | None:
    try:
        der = sock.getpeercert(binary_form=True)
    except Exception:
        return None
    if not der:
        return None
    return hashlib.sha256(der).hexdigest()


def _handle(sock: ssl.SSLSocket, addr) -> None:
    try:
        fp = _client_fingerprint(sock)
        if fp is None:
            common.log_dot(None, _peer(addr), "rejected", "no client certificate")
            return
        device = _authorize(fp)
        if device is None:
            return
        _serve(sock, addr, device)
    except Exception:
        common.log_dot(None, _peer(addr), "error", traceback.format_exc(limit=2))
    finally:
        try:
            sock.close()
        except OSError:
            pass


def run() -> None:
    """Start the DoT listener (blocking); call from a thread or as a module."""
    from . import pki

    pki.ensure_devices()
    server_crt, server_key = pki.ensure_server_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # TLS 1.2 (not 1.3): the server's certificate check happens inside the
    # handshake, so a revoked/absent client certificate makes wrap_socket()
    # fail on the client side immediately instead of on the first query.
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(server_crt, server_key)
    ctx.load_verify_locations(pki.ca_cert_path())
    ctx.verify_mode = ssl.CERT_REQUIRED   # mutual TLS: client cert mandatory

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((common.DOT_HOST, common.DOT_PORT))
    srv.listen(64)
    threading.Thread(target=_watch_revocations, daemon=True).start()
    print(f"[dot] {common.FQDN} on tls/{common.DOT_PORT} (mutual TLS)",
          flush=True)
    while True:
        try:
            raw, addr = srv.accept()
        except OSError:
            continue
        try:
            raw.settimeout(10)
            tls = ctx.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            common.log_dot(None, _peer(addr), "rejected", f"TLS handshake failed: {exc}")
            try:
                raw.close()
            except OSError:
                pass
            continue
        threading.Thread(target=_handle, args=(tls, addr), daemon=True).start()


def main() -> None:
    common.init_db()
    run()


if __name__ == "__main__":
    main()
