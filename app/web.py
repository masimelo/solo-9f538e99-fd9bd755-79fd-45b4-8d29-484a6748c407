"""FastAPI operations console.

Serves a single-page console that can
  * switch the authoritative endpoint's behaviour for the fixed domain
    (A record / NXDOMAIN / delayed A / timeout),
  * fire a real DNS query at the resolver and show the actual reply together
    with where it came from (upstream / cache-fresh / cache-stale / none),
  * run the same real A query for service.example from either drill device over
    its mutual-TLS DoT connection, and
  * decommission a device: its certificate is revoked in the shared state
    plane and the resolver must confirm it has closed that device's live
    connections (and will refuse new ones) before the console reports success,
  * show the resolver cache state (with live countdowns) and the query logs
    of both the resolver and the authoritative endpoint.
"""
from __future__ import annotations

import ipaddress
import sqlite3
import time

import uvicorn
from dnslib import QTYPE, RCODE, DNSRecord
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from . import common, dotclient, pki

app = FastAPI(title="DNS duty console")

PAGE = """<!doctype html>
<html lang="zh">
<head>
<meta charset="utf-8">
<title>DNS 值班控制台</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem; background:#f6f7f9; color:#222; }
  h1 { font-size: 1.3rem; }
  section { background:#fff; border:1px solid #ddd; border-radius:8px;
            padding:1rem 1.2rem; margin-bottom:1rem; }
  h2 { font-size:1rem; margin-top:0; }
  label { margin-right:1rem; cursor:pointer; }
  input[type=text] { width:9rem; }
  input[type=number] { width:5rem; }
  button { padding:.35rem 1rem; cursor:pointer; }
  table { border-collapse:collapse; width:100%; font-size:.82rem; }
  th, td { border:1px solid #e2e2e2; padding:.25rem .5rem; text-align:left; }
  th { background:#f0f1f4; }
  pre { background:#0d1420; color:#cfe3ff; padding:.7rem; border-radius:6px;
        overflow:auto; font-size:.78rem; }
  .pill { display:inline-block; padding:.1rem .55rem; border-radius:1rem;
          background:#e8ecf3; font-size:.8rem; margin-right:.4rem; }
  .ok { color:#0a7a2f; } .bad { color:#b00020; } .muted { color:#777; }
  #qresult b { font-size:1.05rem; }
</style>
</head>
<body>
<h1>DNS 值班控制台 — <code id="dom">…</code></h1>
<p class="muted" id="params"></p>

<section>
  <h2>1. 权威端行为切换</h2>
  <label><input type="radio" name="mode" value="a"> A 记录</label>
  <label><input type="radio" name="mode" value="nxdomain"> NXDOMAIN</label>
  <label><input type="radio" name="mode" value="delay"> 延迟应答</label>
  <label><input type="radio" name="mode" value="timeout"> 超时（不应答）</label>
  <p>
    A 记录 IP：<input type="text" id="ip" value="192.0.2.10">
    &nbsp; 延迟秒数：<input type="number" id="delay" value="3" min="0" step="0.5">
    &nbsp; <button onclick="applyMode()">应用</button>
    <span id="modemsg"></span>
  </p>
  <p class="muted">当前权威端模式：<b id="curmode">…</b>（每 2 秒自动刷新）</p>
</section>

<section>
  <h2>2. 发起查询（经解析器，UDP）</h2>
  <button onclick="doQuery()">查询 A 记录</button>
  <span id="qmsg"></span>
  <div id="qresult"></div>
  <pre id="qraw" style="display:none"></pre>
</section>

<section>
  <h2>3. 设备（DoT 双向 TLS）</h2>
  <p class="muted">两台演练设备各自持有本地 CA 签发的客户端证书；解析器只接受
    未停用证书。同一 DoT 连接可连续查询多次。</p>
  <table id="devtable"><thead><tr>
    <th>设备</th><th>证书序列号</th><th>指纹 (SHA-256)</th><th>状态</th>
    <th>查询</th><th>停用</th>
  </tr></thead><tbody></tbody></table>
  <div id="dotresult"></div>
  <pre id="dotraw" style="display:none"></pre>
</section>

<section>
  <h2>4. 解析器缓存状态</h2>
  <div id="cache">…</div>
</section>

<section>
  <h2>5. 解析器查询日志（最近 15 条）</h2>
  <table id="rlog"><thead><tr>
    <th>时间</th><th>名称</th><th>类型</th><th>来源</th><th>RCODE</th><th>答复</th><th>说明</th>
  </tr></thead><tbody></tbody></table>
</section>

<section>
  <h2>6. 权威端接收日志（最近 15 条）</h2>
  <table id="alog"><thead><tr>
    <th>时间</th><th>名称</th><th>类型</th><th>模式</th><th>动作</th><th>说明</th>
  </tr></thead><tbody></tbody></table>
</section>

<section>
  <h2>7. DoT 连接日志（最近 20 条）</h2>
  <table id="dlog"><thead><tr>
    <th>时间</th><th>设备</th><th>对端</th><th>事件</th><th>说明</th>
  </tr></thead><tbody></tbody></table>
</section>

<script>
let serverOffset = 0;  // server_now - client_now

function fmtTs(ts) {
  return new Date((ts) * 1000).toLocaleTimeString();
}
function countdown(ts) {
  const left = ts - (Date.now() / 1000 + serverOffset);
  if (left <= 0) return '<span class="bad">已过期</span>';
  return '<span class="ok">剩 ' + left.toFixed(1) + 's</span>';
}

async function refresh() {
  try {
    const s = await (await fetch('/api/state')).json();
    serverOffset = s.now - Date.now() / 1000;
    document.getElementById('dom').textContent = s.domain;
    document.getElementById('params').textContent =
      `成功答复 TTL=${s.params.fresh_ttl}s · 过期后旧 A 最多沿用 ${s.params.stale_window}s` +
      ` · 上游超时 ${s.params.upstream_timeout}s`;
    const c = s.control;
    if (c) {
      document.getElementById('curmode').textContent =
        `${c.mode}（A=${c.ip}，延迟=${c.delay_seconds}s，更新于 ${fmtTs(c.updated_at)}）`;
      document.querySelector(`input[name=mode][value=${c.mode}]`).checked = true;
      if (document.activeElement.id !== 'ip') document.getElementById('ip').value = c.ip;
      if (document.activeElement.id !== 'delay')
        document.getElementById('delay').value = c.delay_seconds;
    }
    const k = s.cache;
    document.getElementById('cache').innerHTML = k ?
      `<span class="pill">rcode=${k.rcode}</span>` +
      (k.a_record ? `<span class="pill">A=${k.a_record}</span>` : '<span class="pill">无 A 记录</span>') +
      `<span class="pill">fresh: ${countdown(k.fresh_until)}</span>` +
      (k.stale_until ? `<span class="pill">stale: ${countdown(k.stale_until)}</span>`
                     : '<span class="pill">无 stale 备用</span>') +
      (k.nx_confirmed_at ? `<span class="pill">NXDOMAIN 确认于 ${fmtTs(k.nx_confirmed_at)}</span>` : '')
      : '<span class="muted">（缓存为空）</span>';
    fillLog('rlog', s.resolver_log, r =>
      [fmtTs(r.ts), r.qname, r.qtype, r.source, r.rcode, r.answers, r.detail]);
    fillLog('alog', s.auth_log, r =>
      [fmtTs(r.ts), r.qname, r.qtype, r.mode, r.action, r.detail]);
    fillLog('dlog', s.dot_log || [], r =>
      [fmtTs(r.ts), r.device, r.peer, r.action, r.detail]);
    const tb = document.querySelector('#devtable tbody');
    tb.innerHTML = s.devices.map(d => {
      const revoked = d.status !== 'active';
      const status = revoked
        ? `<span class="bad">已停用${d.revoked_at ? ' @' + fmtTs(d.revoked_at) : ''}</span>`
        : '<span class="ok">有效</span>';
      const revokeBtn = revoked
        ? `<button disabled>已停用</button>`
        : `<button onclick="revokeDevice('${d.name}')">停用</button>`;
      return `<tr><td>${d.name}</td><td>${d.serial}</td>` +
        `<td style="font-family:monospace">${d.fingerprint.slice(0, 24)}…</td>` +
        `<td>${status}</td>` +
        `<td><button onclick="dotQuery('${d.name}')">经 DoT 查询</button></td>` +
        `<td>${revokeBtn}</td></tr>`;
    }).join('');
  } catch (e) { console.log(e); }
}

function fillLog(id, rows, cols) {
  const tb = document.querySelector('#' + id + ' tbody');
  tb.innerHTML = rows.map(r =>
    '<tr>' + cols(r).map(x => `<td>${x ?? ''}</td>`).join('') + '</tr>').join('');
}

async function applyMode() {
  const mode = document.querySelector('input[name=mode]:checked').value;
  const body = { mode, ip: document.getElementById('ip').value,
                 delay_seconds: parseFloat(document.getElementById('delay').value) };
  const r = await (await fetch('/api/mode', { method: 'POST',
    headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body) })).json();
  document.getElementById('modemsg').textContent = r.ok ? ' ✔ 已切换' : ' ✘ ' + r.error;
  refresh();
}

async function doQuery() {
  document.getElementById('qmsg').textContent = ' 查询中…';
  const r = await (await fetch('/api/query', {method: 'POST'})).json();
  document.getElementById('qmsg').textContent = '';
  const el = document.getElementById('qresult');
  if (!r.ok) { el.innerHTML = '<b class="bad">查询失败：' + r.error + '</b>'; return; }
  const ans = r.answers.length
    ? r.answers.map(a => `${a.type} ${a.data} <span class="muted">TTL=${a.ttl}s</span>`).join('，')
    : '（无应答记录）';
  el.innerHTML = `<p><b>${r.rcode}</b> &nbsp; ${ans} &nbsp; ` +
    `<span class="pill">来源：${r.source}</span> ` +
    `<span class="muted">${r.elapsed_ms}ms · ${r.meta.join(' ')}</span></p>`;
  const raw = document.getElementById('qraw');
  raw.style.display = 'block';
  raw.textContent = r.raw;
  refresh();
}

async function dotQuery(device) {
  const el = document.getElementById('dotresult');
  el.innerHTML = `<p class="muted">${device} 经 DoT 查询中…</p>`;
  const r = await (await fetch('/api/dot_query', { method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ device }) })).json();
  if (!r.ok) {
    el.innerHTML = `<p><b class="bad">${device} 查询被拒绝：</b> ${r.error}</p>`;
    refresh();
    return;
  }
  const ans = r.answers.length
    ? r.answers.map(a => `${a.type} ${a.data} <span class="muted">TTL=${a.ttl}s</span>`).join('，')
    : '（无应答记录）';
  el.innerHTML = `<p><span class="pill">${device}</span>` +
    `<b>${r.rcode}</b> &nbsp; ${ans} &nbsp; ` +
    `<span class="pill">来源：${r.source}</span> ` +
    `<span class="muted">${r.elapsed_ms}ms · mTLS · 同一连接 ${r.queries} 次查询</span></p>`;
  const raw = document.getElementById('dotraw');
  raw.style.display = 'block';
  raw.textContent = r.raw;
  refresh();
}

async function revokeDevice(device) {
  if (!confirm(`确认停用 ${device} 的证书？其已有 DoT 连接将被关闭，新连接将被拒绝。`))
    return;
  const el = document.getElementById('dotresult');
  el.innerHTML = `<p class="muted">正在停用 ${device}…</p>`;
  const r = await (await fetch('/api/revoke', { method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ device }) })).json();
  el.innerHTML = r.ok
    ? `<p class="ok"><b>${device} 已停用。</b> 解析器已关闭其 ${r.closed} 条已有连接并拒绝新连接。</p>`
    : `<p class="bad"><b>停用 ${device} 失败：</b> ${r.error}（原授权与已有连接保持不变）</p>`;
  refresh();
}

setInterval(refresh, 2000);
refresh();
</script>
</body>
</html>
"""


class ModeIn(BaseModel):
    mode: str
    ip: str | None = None
    delay_seconds: float | None = None


class DeviceIn(BaseModel):
    device: str


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return PAGE


@app.get("/api/state")
def state() -> dict:
    return {
        "now": time.time(),
        "domain": common.FQDN,
        "params": {
            "fresh_ttl": common.FRESH_TTL,
            "stale_window": common.STALE_WINDOW,
            "upstream_timeout": common.UPSTREAM_TIMEOUT,
        },
        "control": common.get_control(),
        "cache": common.get_cache(),
        "devices": common.get_devices(),
        "resolver_log": common.recent("query_log"),
        "auth_log": common.recent("auth_log"),
        "dot_log": common.recent("dot_log", 20),
    }


@app.post("/api/mode")
def set_mode(m: ModeIn):
    if m.mode not in ("a", "nxdomain", "delay", "timeout"):
        return JSONResponse({"ok": False, "error": f"unknown mode {m.mode!r}"}, 400)
    cur = common.get_control() or {"ip": common.DEFAULT_IP,
                                   "delay_seconds": common.DEFAULT_DELAY}
    ip = m.ip if m.ip is not None else cur["ip"]
    delay = m.delay_seconds if m.delay_seconds is not None else cur["delay_seconds"]
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        return JSONResponse({"ok": False, "error": f"bad IPv4 address {ip!r}"}, 400)
    if not (0 <= float(delay) <= 60):
        return JSONResponse({"ok": False, "error": "delay must be 0..60s"}, 400)
    common.set_control(m.mode, ip, float(delay))
    return {"ok": True, "control": common.get_control()}


def _device_or_error(name: str) -> dict | None:
    if name not in common.DEVICES:
        return None
    row = common.get_device(name)
    return row


def _reply_summary(rep, elapsed_ms: int, queries: int) -> dict:
    answers = [
        {"name": str(rr.rname), "type": QTYPE[rr.rtype], "data": str(rr.rdata),
         "ttl": rr.ttl}
        for rr in rep.rr
    ]
    txts = [str(rr.rdata).strip('"') for rr in rep.ar if rr.rtype == QTYPE.TXT]
    source = next(
        (t.split("=", 1)[1].split()[0] for t in txts if t.startswith("source=")),
        "unknown",
    )
    return {
        "ok": True,
        "rcode": RCODE[rep.header.rcode],
        "answers": answers,
        "source": source,
        "meta": txts,
        "elapsed_ms": elapsed_ms,
        "queries": queries,
        "raw": str(rep),
    }


@app.post("/api/dot_query")
def dot_query(req: DeviceIn) -> dict:
    """Query service.example A over the device's mutual-TLS DoT connection.

    Two queries are sent on one TLS connection, which also lets the console
    observe when a previously live connection has been torn down."""
    row = _device_or_error(req.device)
    if row is None:
        return JSONResponse({"ok": False, "error": f"unknown device {req.device!r}"}, 400)
    if row["status"] != "active":
        return JSONResponse({
            "ok": False,
            "error": f"证书已停用（{row['name']}）：解析器拒绝该证书的 DoT 连接",
        }, 403)
    t0 = time.time()
    try:
        sock = dotclient.connect(req.device, common.DOT_CLIENT_HOST,
                                 common.DOT_PORT, timeout=8)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    try:
        q = DNSRecord.question(common.FQDN, "A")
        rep = dotclient.send_one(sock, q, timeout=8)
        dotclient.send_one(sock, q, timeout=8)  # same connection, second query
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"连接被关闭：{type(exc).__name__}: {exc}"}
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return _reply_summary(rep, int((time.time() - t0) * 1000), 2)


@app.post("/api/revoke")
def revoke(req: DeviceIn) -> dict:
    """Decommission a device certificate.

    Success is reported only after the resolver acknowledged the revocation,
    i.e. it has closed the device's live connections and every query path
    refuses the certificate.  If the revocation write itself fails, nothing
    changes: the device stays authorised and its connections stay up.
    """
    name = req.device
    row = _device_or_error(name)
    if row is None:
        return JSONResponse({"ok": False, "error": f"unknown device {name!r}"}, 400)
    if row["status"] == "revoked":
        return {"ok": True, "closed": 0, "already": True,
                "detail": "证书此前已被停用"}
    previous = row["status"]
    try:
        ev = common.revoke_device(name, time.time())
    except Exception as exc:  # noqa: BLE001  (SQLiteError etc.)
        if isinstance(exc, KeyError):
            return JSONResponse({"ok": False, "error": f"unknown device {name!r}"}, 400)
        return JSONResponse({
            "ok": False,
            "error": f"写入停用状态失败（{type(exc).__name__}: {exc}）；"
                     f"原授权与已有连接不变",
        }, 500)

    # Wait for the resolver to close the live connections (it acks only after).
    deadline = time.time() + common.REVOKE_ACK_TIMEOUT
    acked = False
    while time.time() < deadline:
        try:
            with sqlite3.connect(common.DB_PATH, timeout=15) as c:
                c.row_factory = sqlite3.Row
                got = c.execute(
                    "SELECT acked_at FROM revoke_events WHERE id = ?", (ev,)
                ).fetchone()
            if got and got["acked_at"]:
                acked = True
                break
        except sqlite3.Error:
            pass
        time.sleep(0.05)

    if not acked:
        # The resolver never confirmed: put the original authorisation back,
        # so a failed revocation leaves the device and its connections working.
        try:
            common.restore_device(name, previous)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse({
                "ok": False,
                "error": f"解析器未确认停用，回滚也失败：{exc}",
            }, 500)
        return JSONResponse({
            "ok": False,
            "error": f"解析器未在 {common.REVOKE_ACK_TIMEOUT:.0f}s 内确认停用；"
                     f"已回滚，原授权与已有连接保持可用",
        }, 503)

    common.set_revoke_ack(name, ev, True)
    closed = 0
    for r in common.recent("dot_log", 50):
        if r["device"] == name and r["action"] == "revoked":
            for tok in (r["detail"] or "").split():
                if tok.isdigit():
                    closed = int(tok)
                    break
            break
    return {"ok": True, "closed": closed, "device": name,
            "detail": "解析器已关闭该证书的已有连接并拒绝新连接"}


@app.post("/api/query")
def do_query() -> dict:
    """Fire a real A query at the resolver and report the actual reply."""
    query = DNSRecord.question(common.FQDN, "A")
    t0 = time.time()
    try:
        data = query.send(common.RESOLVER_HOST, common.RESOLVER_PORT,
                          timeout=common.UPSTREAM_TIMEOUT + 6)
        rep = DNSRecord.parse(data)
    except Exception as exc:  # noqa: BLE001 - report any transport failure
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    answers = [
        {"name": str(rr.rname), "type": QTYPE[rr.rtype], "data": str(rr.rdata),
         "ttl": rr.ttl}
        for rr in rep.rr
    ]
    txts = [str(rr.rdata).strip('"') for rr in rep.ar if rr.rtype == QTYPE.TXT]
    source = next(
        (t.split("=", 1)[1].split()[0] for t in txts if t.startswith("source=")),
        "unknown",
    )
    return {
        "ok": True,
        "rcode": RCODE[rep.header.rcode],
        "answers": answers,
        "source": source,
        "meta": txts,
        "elapsed_ms": int((time.time() - t0) * 1000),
        "raw": str(rep),
    }


def main() -> None:
    common.init_db()
    pki.ensure_devices()
    uvicorn.run(app, host="0.0.0.0", port=common.WEB_PORT, log_level="warning")


if __name__ == "__main__":
    main()
