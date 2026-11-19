# DNS 值班解析系统（serve-stale 演练）

平台值班场景：内部服务的权威 DNS 失联时，解析器继续为已确认的地址提供解析，
但记录被删除（NXDOMAIN）后绝不把旧地址交给调用方。

## 组成

| 服务 | 模块 | 端口 | 说明 |
|---|---|---|---|
| `auth` | `app.auth_server` | UDP 5354 | 本地权威端，行为可由网页实时切换 |
| `resolver` | `app.resolver` | UDP 5353 + TCP 8853 | 缓存/serve-stale 解析器（UDP）+ 双向 TLS DoT 入口 |
| `web` | `app.web` | HTTP 8000 | FastAPI 操作网页 |

三者通过共享卷上的 SQLite（WAL 模式）协作：`control` 表存权威端行为，
`cache` 表存解析器缓存（**绝对时间戳**），`devices`/`revoke_events` 表存
设备证书授权与停用，`query_log`/`auth_log`/`dot_log` 表供网页展示。
本地 CA 与证书也放在共享卷的 `PKI_DIR`（默认 `/data/pki`）。

## 运行

```bash
docker compose up --build
# 网页:  http://localhost:8000
# 查询:  dig @127.0.0.1 -p 5353 service.example A
# DoT:   双向 TLS，需客户端证书（见下）
```

无 Docker 的本地运行（等价三进程）：

```bash
pip install -r requirements.txt
DB_PATH=/tmp/dns/app.db PKI_DIR=/tmp/dns/pki AUTH_PORT=15354 python -m app.auth_server &
DB_PATH=/tmp/dns/app.db PKI_DIR=/tmp/dns/pki RESOLVER_PORT=15353 AUTH_PORT=15354 \
  DOT_PORT=18853 DOT_HOST=127.0.0.1 python -m app.resolver &
DB_PATH=/tmp/dns/app.db PKI_DIR=/tmp/dns/pki RESOLVER_PORT=15353 WEB_PORT=8000 \
  DOT_PORT=18853 DOT_CLIENT_HOST=127.0.0.1 python -m app.web &
```

自测（自动拉起三进程，跑全部关键交错，约 2 分钟）：

```bash
python tests/selftest.py
```

## 语义（默认值，可用环境变量调整）

- 成功答复 TTL = **5 秒**（`FRESH_TTL`），缓存命中时 TTL 倒数。
- 过期后重新回源；上游超时（`UPSTREAM_TIMEOUT`=2s）时旧 A 最多沿用 **20 秒**
  （`STALE_WINDOW`），应答 TTL 为剩余可用时长；超过即 **SERVFAIL**。
- **NXDOMAIN 只作 5 秒新鲜缓存，绝不作过期备用**：过期+上游超时 → SERVFAIL。
- 解析器确认 NXDOMAIN 时**立即持久清除旧 A**：此后任何答复都不再含旧 A。
- 每次回源用**独立 socket + 随机事务 ID + 问题匹配**，超时后迟到的旧答复
  无人接收、也不会被错配给后续查询，因此无法复活旧记录。
- 缓存期限以绝对 epoch 存于 SQLite，**重启不延长旧 A 的有效期**
  （窗口继续倒数，不会重新计时）。

网页可切换权威端行为：`a`（可改 IP）/ `nxdomain` / `delay`（延迟应答，默认 3s，
大于上游超时，用于演练迟到应答）/ `timeout`（不应答，模拟权威端失联）。
网页"发起查询"经解析器发真实 DNS 查询，展示实际答复（rcode、应答、TTL）
与来源（`upstream` / `cache-fresh` / `cache-stale` / `none`，由解析器在
additional 段 TXT `_src.<域名>` 中带回），并展示双方日志。

固定域名默认 `service.example`（`FIXED_DOMAIN` 可改）。解析器只服务该域名，
其余名称 REFUSED，非 A 查询返回 NODATA。

## 设备认证与停用（DoT + 双向 TLS）

解析器同一进程另开 **TCP 8853**（`DOT_PORT`）做 DNS over TLS，要求**双向 TLS**：

- 首次启动时在 `PKI_DIR` 生成本地 CA（`ca.crt`/`ca.key`）、解析器服务端证书
  （SAN `resolver`/`localhost`/`127.0.0.1`），并为两台演练设备
  `drill-1`、`drill-2` 各签发一张客户端证书（`<设备>.crt`/`.key`）。
- 客户端证书的 SHA-256 指纹登记在 `devices` 表；解析器**每次查询都复核**
  该行状态，只服务 `active` 设备。证书存在与否不影响授权，停用是状态面变更。
- 同一 DoT 连接可连续查询多次（RFC 7858 两字节长度前缀，按序答复）。
- 连接采用 TLS 1.2，使缺少/被拒的客户端证书在**握手阶段**即失败。

网页第 3 节列出两台设备及状态：

- **经 DoT 查询**：以该设备证书建立 mTLS 连接，对 `service.example` 发真实 A
  查询（同一连接上连发两次），展示 rcode、应答、TTL 与来源；失败时展示拒绝原因
  （如证书已停用/握手被拒/连接被关闭）。
- **停用**：把设备行置为 `revoked` 并写入 `revoke_events`；解析器轮询到事件后
  设置该设备所有连接的取消标志、**关闭其全部已有连接**，然后才写入 ack；
  网页等待 ack 后才报告成功。因此“停用成功”必然意味着旧连接已断、新连接被拒。
  - 停用瞬间仍在等上游回包的查询会被**丢弃**（不写回 socket，也不写缓存）。
  - 停用写入失败（如数据库被锁）时，网页如实报错；设备仍为 `active`，
    已有连接与查询照常可用。
  - 停用状态持久化在 SQLite：解析器重启后该证书仍被拒绝；另一台设备与
    原 UDP 入口不受影响。

## 文件

```
app/common.py       配置 + SQLite 状态面（含设备/停用事件）
app/auth_server.py  可控权威端（dnslib 编解码，线程并发）
app/resolver.py     缓存/serve-stale 解析器（UDP + 启动 DoT 前端）
app/dot_server.py   双向 TLS DoT 前端（多查询连接、停用生效点）
app/dotclient.py    设备侧 DoT 客户端（mTLS）
app/pki.py          本地 CA 与设备/服务端证书签发
app/web.py          FastAPI 操作网页
tests/selftest.py   端到端自测（A–J 十组场景）
Dockerfile / docker-compose.yml / requirements.txt
```
