#!/usr/bin/env python3
"""End-to-end self-test for the serve-stale DNS duty system.

Spawns auth + resolver + web on loopback with the production timing
parameters (fresh TTL 5s, stale window 20s, upstream timeout 2s) and drives
the key interleavings:

  A. basic fetch / fresh-cache hit / TTL countdown / refresh after expiry
  B. upstream timeout after expiry -> stale A (<=20s) -> SERVFAIL beyond
  C. confirmed NXDOMAIN purges the old A; NXDOMAIN is never served stale
  D. a late (delayed) old answer cannot resurrect anything
  E. resolver restart does not extend the old A's validity
  F. web console smoke test (page, mode switch, query, state)
  G. device DoT (mutual TLS): certs from the local CA, multi-query connection,
     a device without a certificate is rejected
  H. decommission: the resolver closes the device's live DoT connections and
     refuses new ones; drill-2 and the UDP entry keep working
  I. a failed revocation write leaves the device authorised and its connection
     up; a revoked certificate stays refused after a resolver restart
  J. a query still awaiting its upstream reply when the device is revoked
     never receives that reply (and the cache is untouched)

Exits non-zero if any check fails.  Runtime: ~2 minutes.
"""
from __future__ import annotations

import json
import os
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dnslib import QTYPE, DNSRecord  # noqa: E402

DOMAIN = "service.example"
AUTH_PORT, RES_PORT, WEB_PORT = 15354, 15353, 18000
DOT_PORT = 18853
TMP = tempfile.mkdtemp(prefix="dns-selftest-")
DB = os.path.join(TMP, "app.db")
PKI = os.path.join(TMP, "pki")

env = dict(os.environ)
env.update(
    DB_PATH=DB,
    FIXED_DOMAIN=DOMAIN,
    AUTH_HOST="127.0.0.1",
    AUTH_PORT=str(AUTH_PORT),
    RESOLVER_HOST="127.0.0.1",
    RESOLVER_PORT=str(RES_PORT),
    WEB_PORT=str(WEB_PORT),
    PKI_DIR=PKI,
    DOT_PORT=str(DOT_PORT),
    DOT_HOST="127.0.0.1",
    DOT_CLIENT_HOST="127.0.0.1",
    FRESH_TTL="5",
    STALE_WINDOW="20",
    UPSTREAM_TIMEOUT="2",
    DEFAULT_IP="192.0.2.10",
    DEFAULT_DELAY="3",
    PYTHONPATH=ROOT,
    PYTHONUNBUFFERED="1",
)
# Let the self-test's own helpers (dotclient, common) read the same paths.
os.environ.update(env)

from app import common, dotclient, pki  # noqa: E402

procs: dict[str, subprocess.Popen] = {}
FAILS: list[str] = []


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def start(name: str, module: str) -> None:
    log = open(os.path.join(TMP, f"{name}.log"), "ab")
    procs[name] = subprocess.Popen(
        [sys.executable, "-m", module],
        cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT,
    )


def stop(name: str) -> None:
    p = procs.get(name)
    if p and p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()


def set_mode(mode: str, ip: str = "192.0.2.10", delay: float = 3.0) -> None:
    conn = sqlite3.connect(DB, timeout=15)
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute(
        "INSERT INTO control(id, mode, ip, delay_seconds, updated_at)"
        " VALUES (1, ?, ?, ?, ?)"
        " ON CONFLICT(id) DO UPDATE SET mode=excluded.mode, ip=excluded.ip,"
        " delay_seconds=excluded.delay_seconds, updated_at=excluded.updated_at",
        (mode, ip, delay, time.time()),
    )
    conn.commit()
    conn.close()


def get_cache() -> dict | None:
    conn = sqlite3.connect(DB, timeout=15)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM cache WHERE id = 1").fetchone()
    conn.close()
    return dict(row) if row else None


def auth_actions() -> list[tuple]:
    conn = sqlite3.connect(DB, timeout=15)
    rows = conn.execute(
        "SELECT mode, action, detail FROM auth_log ORDER BY id"
    ).fetchall()
    conn.close()
    return rows


def clear_cache() -> None:
    conn = sqlite3.connect(DB, timeout=15)
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("DELETE FROM cache WHERE id = 1")
    conn.commit()
    conn.close()


def dns_query() -> tuple[int, list[tuple], str | None]:
    """Returns (rcode, [(type, data, ttl)], source)."""
    q = DNSRecord.question(DOMAIN, "A")
    data = q.send("127.0.0.1", RES_PORT, timeout=8)
    rep = DNSRecord.parse(data)
    answers = [(QTYPE[rr.rtype], str(rr.rdata), rr.ttl) for rr in rep.rr]
    src = None
    for rr in rep.ar:
        if rr.rtype == QTYPE.TXT:
            txt = str(rr.rdata).strip('"')
            if txt.startswith("source="):
                src = txt.split("=", 1)[1].split()[0]
    return rep.header.rcode, answers, src


def check(name: str, cond: bool, info: str = "") -> None:
    print(f"  [{'PASS' if cond else 'FAIL'}] {name} {info}", flush=True)
    if not cond:
        FAILS.append(name)


def sleep_until(ts: float) -> None:
    time.sleep(max(0.0, ts - time.time()))


def wait_resolver_ready(timeout: float = 25) -> bool:
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            dns_query()
            return True
        except Exception:
            time.sleep(0.3)
    return False


def wait_web_ready(timeout: float = 25) -> bool:
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{WEB_PORT}/api/state", timeout=2
            ) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.3)
    return False


def wait_dot_ready(timeout: float = 25) -> bool:
    import socket
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            socket.create_connection(("127.0.0.1", DOT_PORT), 0.5).close()
            return True
        except OSError:
            time.sleep(0.3)
    return False


def dot_query(device: str, timeout: float = 5.0) -> DNSRecord:
    return dotclient.query(device, DOMAIN, "A", "127.0.0.1", DOT_PORT, timeout)


def post_json(path: str, body: dict, timeout: float = 15) -> tuple[int, dict]:
    req = urllib.request.Request(
        f"http://127.0.0.1:{WEB_PORT}{path}",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def control_ip() -> str:
    conn = sqlite3.connect(DB, timeout=15)
    ip = conn.execute("SELECT ip FROM control WHERE id = 1").fetchone()[0]
    conn.close()
    return ip


def device_status(name: str) -> str | None:
    row = common.get_device(name)
    return row["status"] if row else None


def dot_log_actions() -> list[tuple]:
    conn = sqlite3.connect(DB, timeout=15)
    rows = conn.execute(
        "SELECT device, action, detail FROM dot_log ORDER BY id").fetchall()
    conn.close()
    return rows


# --------------------------------------------------------------------------
# scenario
# --------------------------------------------------------------------------
def main() -> int:
    print(f"[selftest] workdir={TMP}", flush=True)
    start("auth", "app.auth_server")
    start("resolver", "app.resolver")
    start("web", "app.web")
    try:
        if not (wait_resolver_ready() and wait_web_ready()):
            print("  [FAIL] services did not come up")
            return 1

        # -- A. basic fetch / fresh cache / refresh --------------------------
        print("A. 基本应答与新鲜缓存", flush=True)
        clear_cache()  # the readiness probe already populated the cache
        set_mode("a", "192.0.2.10")
        rc, ans, src = dns_query()
        check("A1 上游取回 A", rc == 0 and ans == [("A", "192.0.2.10", 5)]
              and src == "upstream", f"rcode={rc} ans={ans} src={src}")
        rc, ans, src = dns_query()
        check("A2 命中新鲜缓存", rc == 0 and src == "cache-fresh"
              and ans and ans[0][1] == "192.0.2.10" and 1 <= ans[0][2] <= 5,
              f"ans={ans} src={src}")
        set_mode("a", "192.0.2.20")  # change the A record on the auth side
        rc, ans, src = dns_query()
        check("A3 缓存期内仍给旧 IP", rc == 0 and src == "cache-fresh"
              and ans and ans[0][1] == "192.0.2.10", f"ans={ans} src={src}")
        time.sleep(5.5)
        rc, ans, src = dns_query()
        check("A4 过期后重新取回新 IP", rc == 0 and src == "upstream"
              and ans == [("A", "192.0.2.20", 5)], f"ans={ans} src={src}")
        cache = get_cache()
        fresh_until, stale_until = cache["fresh_until"], cache["stale_until"]

        # -- B. stale on timeout, SERVFAIL beyond the window -----------------
        print("B. 过期+上游超时 -> 旧 A 沿用 <=20s -> SERVFAIL", flush=True)
        set_mode("timeout")
        sleep_until(fresh_until + 0.5)
        t0 = time.time()
        rc, ans, src = dns_query()
        check("B1 上游超时后给旧 A(stale)",
              rc == 0 and src == "cache-stale" and ans
              and ans[0][1] == "192.0.2.20"
              and stale_until - time.time() - 1 <= ans[0][2] <= 20,
              f"ans={ans} src={src} 耗时={time.time()-t0:.1f}s")
        sleep_until(stale_until - 4)
        rc, ans, src = dns_query()
        check("B2 窗口末尾仍是 stale", rc == 0 and src == "cache-stale",
              f"ans={ans} src={src}")
        sleep_until(stale_until + 1)
        rc, ans, src = dns_query()
        check("B3 超过 20s 返回 SERVFAIL", rc == 2 and not ans and src == "none",
              f"rcode={rc} ans={ans} src={src}")

        # -- C. NXDOMAIN purges old A; NXDOMAIN never served stale -----------
        print("C. 确认 NXDOMAIN 清除旧 A；NXDOMAIN 不作过期备用", flush=True)
        set_mode("a", "192.0.2.30")
        rc, ans, src = dns_query()
        assert rc == 0 and src == "upstream", f"setup failed: {rc} {src}"
        set_mode("nxdomain")
        time.sleep(5.5)  # let the fresh A expire
        rc, ans, src = dns_query()
        check("C1 上游确认 NXDOMAIN", rc == 3 and not ans and src == "upstream",
              f"rcode={rc} ans={ans} src={src}")
        cache = get_cache()
        check("C2 旧 A 已被持久清除",
              cache["rcode"] == "NXDOMAIN" and cache["a_record"] is None
              and cache["stale_until"] is None,
              f"cache={cache}")
        set_mode("timeout")
        time.sleep(5.5)  # let the fresh NXDOMAIN expire
        rc, ans, src = dns_query()
        check("C3 NXDOMAIN 不作 stale 备用 -> SERVFAIL",
              rc == 2 and not ans and src == "none",
              f"rcode={rc} ans={ans} src={src}")

        # -- D. late old answer cannot resurrect -----------------------------
        print("D. 超时后迟到的旧答复不能复活记录", flush=True)
        set_mode("a", "192.0.2.40")
        rc, ans, src = dns_query()
        assert rc == 0 and src == "upstream", f"setup failed: {rc} {src}"
        set_mode("delay", "192.0.2.40", 3.0)  # 3s delay > 2s upstream timeout
        time.sleep(5.5)  # fresh A expires
        t0 = time.time()
        rc, ans, src = dns_query()  # upstream times out at 2s; delayed A lands ~1s later
        check("D1 延迟模式下先按超时处理 -> stale",
              rc == 0 and src == "cache-stale" and 1.8 <= time.time() - t0 <= 4,
              f"ans={ans} src={src} 耗时={time.time()-t0:.1f}s")
        time.sleep(1.5)  # the delayed A has now arrived at a closed socket
        set_mode("nxdomain")
        rc, ans, src = dns_query()
        check("D2 随后确认 NXDOMAIN", rc == 3 and src == "upstream",
              f"rcode={rc} src={src}")
        set_mode("timeout")
        time.sleep(5.5)  # past NXDOMAIN freshness; delayed A long arrived
        rc, ans, src = dns_query()
        check("D3 迟到旧 A 未复活任何记录 -> SERVFAIL",
              rc == 2 and not ans, f"rcode={rc} ans={ans} src={src}")
        cache = get_cache()
        check("D4 缓存中仍无 A 记录", cache["a_record"] is None,
              f"cache={cache}")
        delayed = [r for r in auth_actions() if r[0] == "delay" and r[1] == "answered"]
        check("D5 权威端确实发出过延迟应答（被解析器丢弃）", len(delayed) >= 1,
              f"delay 应答次数={len(delayed)}")

        # -- E. restart does not extend validity -----------------------------
        print("E. 重启不延长旧 A 有效期", flush=True)
        set_mode("a", "192.0.2.50")
        rc, ans, src = dns_query()
        assert rc == 0 and src == "upstream", f"setup failed: {rc} {src}"
        stale_until = get_cache()["stale_until"]
        time.sleep(4)
        stop("resolver")
        time.sleep(1)
        start("resolver", "app.resolver")  # restart with the same DB
        set_mode("timeout")
        assert wait_resolver_ready(), "resolver did not come back"
        sleep_until(stale_until - 4)
        rc, ans, src = dns_query()
        check("E1 重启后窗口内仍可用旧 A(绝对期限未变)",
              rc == 0 and src == "cache-stale" and ans
              and ans[0][1] == "192.0.2.50", f"ans={ans} src={src}")
        sleep_until(stale_until + 2)
        rc, ans, src = dns_query()
        check("E2 到达原绝对期限即 SERVFAIL（未被重启延长）",
              rc == 2 and not ans, f"rcode={rc} ans={ans} src={src}")

        # -- F. web console smoke test ---------------------------------------
        print("F. 网页控制台冒烟", flush=True)
        with urllib.request.urlopen(f"http://127.0.0.1:{WEB_PORT}/", timeout=5) as r:
            body = r.read().decode()
        check("F1 主页可访问", r.status == 200 and "DNS" in body)
        req = urllib.request.Request(
            f"http://127.0.0.1:{WEB_PORT}/api/mode",
            data=json.dumps({"mode": "a", "ip": "192.0.2.60"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            ok = json.load(r)["ok"]
        check("F2 网页切换模式生效", ok and get_control_mode() == "a")
        req = urllib.request.Request(f"http://127.0.0.1:{WEB_PORT}/api/query",
                                     method="POST")
        with urllib.request.urlopen(req, timeout=15) as r:
            res = json.load(r)
        check("F3 网页发起查询并显示来源",
              res["ok"] and res["rcode"] == "NOERROR"
              and res["source"] in ("upstream", "cache-fresh")
              and res["answers"] and res["answers"][0]["data"] == "192.0.2.60",
              f"res={res.get('rcode')} src={res.get('source')}")
        with urllib.request.urlopen(
                f"http://127.0.0.1:{WEB_PORT}/api/state", timeout=5) as r:
            st = json.load(r)
        check("F4 状态接口含控制/缓存/日志",
              st["control"]["mode"] == "a" and st["cache"]
              and len(st["resolver_log"]) > 0 and len(st["auth_log"]) > 0)
        req = urllib.request.Request(
            f"http://127.0.0.1:{WEB_PORT}/api/mode",
            data=json.dumps({"mode": "bogus"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
            check("F5 非法模式被拒绝", False)
        except urllib.error.HTTPError as e:
            check("F5 非法模式被拒绝", e.code == 400)

        # -- G. device DoT: local CA, mTLS, multi-query connection -----------
        print("G. 设备 DoT（双向 TLS，本地 CA 签发）", flush=True)
        check("G1 两台演练设备各有一张 CA 签发的证书",
              all(os.path.exists(os.path.join(PKI, f"{d}.crt"))
                  and os.path.exists(os.path.join(PKI, f"{d}.key"))
                  for d in common.DEVICES)
              and all(device_status(d) == "active" for d in common.DEVICES),
              f"pki={sorted(os.listdir(PKI))}")
        certs = {}
        for d in common.DEVICES:
            crt = pki._load(os.path.join(PKI, f"{d}.crt"))
            ca = pki._load(os.path.join(PKI, "ca.crt"))
            certs[d] = pki.fingerprint(crt)
            check(f"G2 {d} 证书由本地 CA 签发",
                  crt.issuer == ca.subject, f"issuer={crt.issuer.rfc4514_string()}")
        check("G3 两台设备证书不同",
              certs[common.DEVICES[0]] != certs[common.DEVICES[1]])

        set_mode("a", "192.0.2.10")
        clear_cache()
        want = control_ip()
        sock = dotclient.connect("drill-1", "127.0.0.1", DOT_PORT, timeout=8)
        try:
            q = DNSRecord.question(DOMAIN, "A")
            r1 = dotclient.send_one(sock, q, timeout=8)
            r2 = dotclient.send_one(sock, q, timeout=8)
            check("G4 同一 DoT 连接连续两次真实 A 查询",
                  r1.header.rcode == 0 and r2.header.rcode == 0
                  and any(str(rr.rdata) == want for rr in r1.rr)
                  and any(str(rr.rdata) == want for rr in r2.rr),
                  f"rcode={r1.header.rcode}/{r2.header.rcode} want={want}")
        finally:
            sock.close()

        # No client certificate at all -> refused during the handshake.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(pki.ca_cert_path())
        try:
            import socket as _socket
            bad = ctx.wrap_socket(
                _socket.create_connection(("127.0.0.1", DOT_PORT), 5),
                server_hostname=None)
            bad.close()
            check("G5 无客户端证书被拒绝", False, "handshake succeeded")
        except Exception as exc:  # noqa: BLE001
            check("G5 无客户端证书被拒绝", True, type(exc).__name__)

        # -- H. decommission closes live connections, refuses new ones -------
        print("H. 停用设备：关闭已有连接并拒绝新连接", flush=True)
        live = dotclient.connect("drill-1", "127.0.0.1", DOT_PORT, timeout=8)
        check("H1 停用前 drill-1 可查询",
              dotclient.send_one(live, DNSRecord.question(DOMAIN, "A"),
                                 timeout=8).header.rcode == 0)
        status, res = post_json("/api/revoke", {"device": "drill-1"})
        check("H2 网页停用成功且解析器确认已关闭连接",
              status == 200 and res.get("ok") and res.get("closed", 0) >= 1,
              f"status={status} res={res}")
        try:
            dotclient.send_one(live, DNSRecord.question(DOMAIN, "A"), timeout=4)
            closed = False
        except Exception:  # noqa: BLE001
            closed = True
        finally:
            try:
                live.close()
            except OSError:
                pass
        check("H3 已有连接已被解析器关闭", closed)
        try:
            dotclient.query("drill-1", DOMAIN, "A", "127.0.0.1", DOT_PORT,
                            timeout=4)
            refused = False
        except Exception:  # noqa: BLE001
            refused = True
        check("H4 该证书的新连接被拒绝", refused)
        check("H5 停用状态已持久化", device_status("drill-1") == "revoked")
        r = dot_query("drill-2")
        check("H6 另一台设备仍可查询",
              r.header.rcode == 0 and any(str(rr.rdata) == want for rr in r.rr))
        rc, ans, src = dns_query()
        check("H7 原 UDP 入口照常服务",
              rc == 0 and ans and ans[0][1] == want, f"ans={ans}")

        # -- I. failed revocation write / survived restart -------------------
        print("I. 停用写入失败则原授权不变；重启后仍拒绝", flush=True)
        # Make the web's revocation write fail by holding an exclusive lock on
        # the database for longer than the web's busy timeout.
        stop("web")
        env["DB_BUSY_TIMEOUT_MS"] = "300"
        start("web", "app.web")
        assert wait_web_ready(), "web did not come back"
        hog = sqlite3.connect(DB, timeout=15)
        hog.execute("BEGIN EXCLUSIVE")
        try:
            status, res = post_json("/api/revoke", {"device": "drill-2"})
        finally:
            hog.rollback()
            hog.close()
        check("I1 停用写入失败被如实报告",
              status >= 400 and not res.get("ok"), f"status={status} res={res}")
        check("I2 写入失败后设备仍为有效", device_status("drill-2") == "active")
        r = dot_query("drill-2")
        check("I3 写入失败后已有授权照常可用",
              r.header.rcode == 0 and any(str(rr.rdata) == want for rr in r.rr))
        env.pop("DB_BUSY_TIMEOUT_MS", None)
        stop("web")
        start("web", "app.web")
        assert wait_web_ready(), "web did not come back"
        # A revoked certificate must stay revoked across a resolver restart.
        stop("resolver")
        start("resolver", "app.resolver")
        assert wait_resolver_ready() and wait_dot_ready(), "resolver did not come back"
        try:
            dotclient.query("drill-1", DOMAIN, "A", "127.0.0.1", DOT_PORT,
                            timeout=4)
            still_refused = False
        except Exception:  # noqa: BLE001
            still_refused = True
        check("I4 重启后已停用证书仍被拒绝", still_refused)
        r = dot_query("drill-2")
        check("I5 重启后另一台设备仍可查询", r.header.rcode == 0)

        # -- J. in-flight reply is discarded on decommission ------------------
        print("J. 停用丢弃未回包的答复", flush=True)
        post_json("/api/mode",
                  {"mode": "delay", "delay_seconds": 3.0, "ip": "192.0.2.99"})
        clear_cache()
        conn = sqlite3.connect(DB, timeout=15)
        inflight = dotclient.connect("drill-2", "127.0.0.1", DOT_PORT, timeout=8)
        try:
            data = DNSRecord.question(DOMAIN, "A").pack()
            inflight.sendall(len(data).to_bytes(2, "big") + data)
            time.sleep(0.6)  # resolver is now waiting on the delayed upstream
            status, res = post_json("/api/revoke", {"device": "drill-2"})
            check("J1 查询在途时停用成功", status == 200 and res.get("ok"),
                  f"status={status} res={res}")
            inflight.settimeout(8)
            got = b""
            try:
                got = inflight.recv(2)
            except Exception:  # noqa: BLE001
                pass
            check("J2 在途查询的答复被丢弃（连接关闭、未回包）", got == b"",
                  f"received={got!r}")
        finally:
            try:
                inflight.close()
            except OSError:
                pass
        time.sleep(3)  # the delayed upstream answer has arrived by now
        cache = get_cache()
        check("J3 被丢弃的答复未写入缓存",
              cache is None or cache["a_record"] != "192.0.2.99", f"cache={cache}")
        discarded = [r for r in dot_log_actions()
                     if r[0] == "drill-2" and r[1] == "discarded"]
        check("J4 解析器记录了丢弃原因", len(discarded) >= 1, f"{discarded}")
        conn.close()
    finally:
        for name in list(procs):
            stop(name)
        print(f"[selftest] logs in {TMP}", flush=True)

    print(f"\n{'=' * 60}\n结果: {len(FAILS)} 项失败" if FAILS
          else f"\n{'=' * 60}\n结果: 全部通过", flush=True)
    return 1 if FAILS else 0


def get_control_mode() -> str:
    conn = sqlite3.connect(DB, timeout=15)
    mode = conn.execute("SELECT mode FROM control WHERE id = 1").fetchone()[0]
    conn.close()
    return mode


if __name__ == "__main__":
    sys.exit(main())
