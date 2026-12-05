# 园区打印代理 · DNS A 记录查询与 PTR 归属服务（FastAPI + dnslib）

面向园区打印代理场景的 DNS 系统：一个 **FastAPI A 记录查询接口** + 一个可**延迟应答、可撤销域名**的本地 **dnslib UDP 权威端**；权威端还提供**管理 API**，让值班员从“仍发布某个 IPv4 地址的多个域名”中选定唯一 **PTR 归属**，从而把打印网关故障日志里的 IP 反查到约定的打印域名。实现 TTL 缓存、按调用独立计时的最长等候时间、超时后 30 秒内过期地址回退、超时后晚到有效回包仍刷新缓存、NXDOMAIN 清缓存，以及**撤名纪元围栏**（撤名确认前发出、晚到的旧地址既不返回也不入缓存）；PTR 侧另有**发送时归属快照**与可选“排完队再确认”。

---

## 1. 需求与实现对照

| 需求 | 实现位置 | 状态 |
|---|---|---|
| FastAPI + dnslib 查询接口，请求可给“最长等候时间” | `app/proxy/main.py`（`POST /v1/query`、`GET /v1/a/{domain}?timeout=`）；`app/proxy/resolver.py` 用 `asyncio.wait_for(shield(...), timeout)` 按调用计时 | ✅ 实测 |
| 本地 UDP 权威端，能延迟应答 | `app/auth_dns/server.py` 的 `AuthDnsProtocol`；每域/全局延迟，回包在收包时**快照构建**、`loop.call_later` 延迟发出；管理面 `POST /admin/delay` | ✅ 实测（1.0/1.2/2.2s 延迟） |
| 权威端能撤销域名 | `ZoneState.revoke()` 删 A 记录并立 NXDOMAIN 墓碑；`POST /admin/domains/{name}/revoke`；撤名后新查询 rcode=3 | ✅ 实测（直连 UDP 与 HTTP 两路） |
| **权威端管理 API：从仍发布该 IPv4 的域名中选一个作为唯一 PTR 目标** | `PUT /admin/ptr/{ip}`（代理侧 `PUT /admin/ptr/{ip}` 透传）；`ZoneState.publishers()` 实时枚举发布者，`set_ptr_owner()` 校验后写入唯一归属；`GET /admin/ptr` 查看归属/发布者/排队数 | ✅ 实测（三个域名共用 `10.70.0.12`，选定 `printer-b` 后真实 UDP PTR 得到该名） |
| **指定失败时保留原归属** | `ZoneState.set_ptr_owner()` 任一校验失败抛 `PtrDesignationError`，不改写 `ptr_owners`；HTTP 409 返回 `previous_owner`/`publishers` | ✅ 实测（不存在域名、已撤名域名、已不再发布该地址的域名三种 409，原归属不变且 PTR 照旧） |
| **选中的域名移除该地址或被撤名时解除指向** | `upsert()`/`revoke()`/`delete()` 后 `_prune_ptr_ownership_for()`；解除时保留该地址的延迟配置、删除域名时按名字解除 | ✅ 实测（移除地址与撤名两路，PTR 立即 NXDOMAIN） |
| **恢复原 A 记录也要重新指定** | 解除只清 owner，不记“期望归属”；重新 `upsert` 不会回填 PTR，必须再 `PUT /admin/ptr` | ✅ 实测（恢复 A 后 PTR 仍 NXDOMAIN，重新指定后恢复） |
| **没有归属时 UDP PTR 返回 NXDOMAIN** | `AuthDnsProtocol._build_ptr_reply()` 无 owner 时 rcode=3；字面 IP 与 `in-addr.arpa` 两种 QNAME 均支持 | ✅ 实测（两种 QNAME 均 rcode=3） |
| **归属变更确认后，PTR 一律按发送时的归属答复；之前已排队的也一样** | PTR 回包在 `datagram_received` 时**构建并快照**，排队期间归属变更/解除不影响已排队报文；延迟用 `loop.call_later` | ✅ 实测（排队中改指 printer-b→printer-a，旧查询仍答 printer-b，新查询答 printer-a） |
| **可以等该地址已排队的应答发完再确认；其他地址 PTR 与 A 查询照常** | `PUT /admin/ptr/{ip}` 的 `await_queued=true` + `await_timeout_seconds`；`ZoneState.ptr_inflight` 按地址计数，等待只针对该地址；超时返回 409 且归属不变 | ✅ 实测（确认等待 0.55s，旧排队答旧名、确认后答新名；另一地址仍在排队且其 PTR/A 不受影响） |
| 缓存未过 TTL 直接答复 | `app/proxy/cache.py` `get_fresh()`；命中返回 `source="cache"`，不发 DNS | ✅ 实测（权威收包计数差值 0） |
| 否则向权威端查询 | `Resolver.query()` 缓存 miss/过期/`refresh=true` 时经 `DnsUdpClient` 发 UDP A 查询 | ✅ |
| 等到本次超时，才可用过期不超过 30 秒的地址 | 陈旧回退只在 `TimeoutError` 分支调用 `cache.get_stale(window=30)`；边界单测 29.99/30/30.01s | ✅ 实测 stale_age≈0.7s + 边界单测 |
| 并发调用各自计时 | 每次 HTTP 请求独立 `wait_for`、独立 txid/`PendingQuery` | ✅ 实测 0.356/0.707/1.007s 三个并发调用 |
| 调用超时后，有效回包仍可刷新缓存 | `wait_for(shield(pending.future))`：超时只放弃等待，reader 仍收包并执行 `_ingest()` | ✅ |
| 收到 NXDOMAIN 清掉该域名缓存地址 | `_ingest()` 遇 rcode=3 即 `cache.evict()` | ✅ |
| 撤名确认前发出的查询，晚收到旧地址不能再返回或缓存 | 每域单调撤名纪元：发查询时记录 epoch；回包入站时 epoch 不一致即围栏丢弃 | ✅ 两条路径均实测 |
| 返回地址或失败原因，并标明来源 | 统一响应 `result` + `source` + `reason` + 中文 `message` | ✅ |
| Docker Compose 可启动的服务 + API 演示 | `Dockerfile`、`docker-compose.yml`（auth-dns + print-proxy、健康检查、UDP 5353→15353）、`/demo` 页面、`scripts/demo.sh`（含 `ptr` 模式）、`scripts/selftest.py` | ✅ 文件齐备；Compose 未在本沙箱实际执行（无 docker，见 §8） |
| 附一组能改归属、发出真实 PTR 查询的调用 | `scripts/demo.sh ptr`：curl 改归属 + 服务端真实 UDP PTR；也可 `dig @127.0.0.1 -p 15353 -t PTR 10.70.0.12`；`scripts/selftest.py` 第 10 组直连 UDP | ✅ 实测 |
| 交付前核对、实测延迟期间换归属和撤名后恢复 A、写清结果 | `pytest` 48 项、`selftest.py` 79 项连跑全过、本文件 §7 | ✅ |

---

## 2. 架构与关键时序

```
                         Docker Compose / 本地进程
┌───────────────────────────────┐        UDP 5353 (容器内)      ┌──────────────────────────────┐
│  print-proxy (FastAPI/uvicorn) │  A query (txid, epoch=N)      │  auth-dns (dnslib + asyncio)  │
│  :8080                         │ ───────────────────────────▶ │  UDP :5353                    │
│                                │                               │  ZoneState: A/TTL/delay/revoked│
│  GET /v1/a/{d}?timeout=        │  delayed A reply (snapshot)   │  回包收包时构建并快照，        │
│  POST /v1/query                │ ◀───────────────────────────  │  call_later(delay) 后发出     │
│  /demo (HTML)                  │                               │                               │
│  /admin/cache /admin/revoke/*  │  HTTP admin :8081             │  FastAPI admin :8081         │
│  /admin/auth/* (透传)          │ ───────────────────────────▶ │  PUT domains / POST delay /  │
│  /internal/revoked/{d} (webhook)│ ◀─────────────────────────── │  POST revoke → webhook 代理   │
│                                │   revoke 结果(含 webhook 状态)│                               │
│  DnsCache(TTL+30s stale)       │                               └──────────────────────────────┘
│  RevocationRegistry(epoch)     │
│  DnsUdpClient(单 socket 读循环, │
│   txid→PendingQuery)           │
└───────────────────────────────┘
```

**缓存/超时决策（每次调用独立）**

1. 缓存新鲜（`now < fetched_at + ttl`）→ 直接 `cache` 返回，不产生 DNS 报文。
2. 否则生成 txid、记录当前撤名纪元，发出 A 查询，`await wait_for(shield(pending.future), timeout)`。
3. 正常收到当前纪元的 A 回包 → reader 先写缓存，调用返回 `authoritative`。
4. 本次超时 → 标记 `pending.timed_out`；**此时才**查 30 秒陈旧窗口：有 → `stale_fallback`；没有 → `timeout / dns_timeout`。
5. 超时后回包迟到：reader 照常处理——当前纪元有效 A 记录仍刷新缓存（计数 `late_cache_refreshes`）。
6. NXDOMAIN → 清缓存，调用得到 `nxdomain`。

**撤名围栏（epoch fence）时序**（自测场景 9a/9b）

```
t=0.0s  客户端发 Q（timeout=0.8 或 3.0），代理记录 epoch=0，UDP 发往权威端
        权威端收包时旧记录存在 → 构建旧地址回包并快照，调度 t=2.2s（或 1.2s）发送
t≈0.4s  调用 POST /admin/revoke/<d>
          代理 → 权威 POST /admin/domains/<d>/revoke（删记录、立 NXDOMAIN 墓碑）
          权威 → 代理 POST /internal/revoked/<d>（webhook）
          代理 epoch 0→1、清空缓存；撤名确认返回
t≈0.8s  9a：0.8s 调用超时 → 返回 timeout、无地址（等待被 shield，pending 保留）
t≈1.2s  9b：旧回包到达，调用仍在等待 → epoch 不符 → 丢弃 → 返回 revoked、无地址
t≈2.2s  9a：旧回包到达 reader → epoch 不符 → fenced_drops++，不写缓存
之后    新查询 → 权威 NXDOMAIN（延迟清零后立即），缓存始终无旧地址
```

权威端的延迟回包在**收包时刻快照**，因此撤名不会取消已调度的旧回包——这正是“撤名时仍有回包在途”的真实模拟；围栏责任在代理侧的纪元比对。撤名有两条等价入口：代理协同接口（推荐，Demo/自测使用）与直接调权威管理面（权威会 webhook 通知代理建立同样的围栏；webhook 失败不影响权威撤名，代理协同接口在 webhook 未送达时会本地补建纪元）。

**PTR 归属与排队应答时序**（自测场景 10.3 / 10.4）

```
权威区：printer-a 与 printer-b 都发布 10.70.0.12；PTR 归属 = printer-b
t=0.0s  PTR 查询 Q1（QNAME=10.70.0.12 或 12.0.70.10.in-addr.arpa，UDP）
        权威端按“收包时的归属”构建回包（answer=printer-b）并快照字节
        该地址排队延迟 1.2s → call_later 1.2s 发送；ptr_inflight[10.70.0.12]=1
t≈0.4s  管理 API 改归属 printer-b → printer-a
         其它地址的 PTR 查询、原有 A 查询立即照常答复（不受该地址排队影响）
t≈1.2s  Q1 发出：仍是 printer-b（发送时归属快照，变更不能改写已排队报文）
t>1.2s  新的 PTR 查询 → printer-a
```

`await_queued=true` 时，确认前先等**该地址** `ptr_inflight` 归零（其它地址的排队不阻塞），等待超时返回 409 且归属不变。移除地址/撤名会释放归属，但保留该地址已配置的 PTR 排队延迟（便于继续演练）；恢复 A 记录不会恢复归属。

---

## 3. 目录结构

```
.
├── Dockerfile                     # 单镜像，compose 用不同 command 跑两个角色
├── docker-compose.yml             # auth-dns(UDP 5353+admin 8081) + print-proxy(8080)
├── requirements.txt               # 运行时依赖（版本已在 Python 3.11 实测锁定）
├── requirements-dev.txt           # pytest / pytest-asyncio / PyYAML
├── pytest.ini
├── examples/zone.json             # 种子区：原有 6 域 + 共用 IPv4 的三个发布域名 + 一条 PTR 归属
├── app/
│   ├── auth_dns/
│   │   ├── state.py               # ZoneState：记录、TTL、延迟、撤名墓碑、PTR 归属/排队、计数
│   │   ├── ptr.py                 # PTR QNAME 解析（字面 IP 与 in-addr.arpa）、归属失败异常
│   │   └── server.py              # dnslib UDP 协议（A/PTR 延迟快照发送）+ FastAPI 管理面 + webhook
│   └── proxy/
│       ├── main.py                # FastAPI 路由、生命周期、CORS、异常处理
│       ├── resolver.py            # 缓存策略/独立超时/陈旧回退/围栏/统计
│       ├── dns_client.py          # asyncio UDP 客户端：单读循环 + txid 分发 + shield 友好
│       ├── ptr_client.py          # 一次性 UDP PTR 查询（/v1/ptr 反查）
│       ├── cache.py               # TTL 缓存 + 30s 陈旧窗口 + 快照
│       ├── epochs.py              # 撤名纪元注册表
│       ├── admin_client.py        # 权威管理面 httpx 客户端（含 PTR 透传）
│       ├── schemas.py             # 请求模型与校验边界
│       ├── validation.py          # 域名/IP 校验
│       └── static/demo.html       # 交互式 API 演示页（查询/一键场景/缓存与区状态/PTR 控制）
├── scripts/
│   ├── selftest.py                # 端到端自测：拉起真实子进程，79 项断言，输出 JSON 报告
│   └── demo.sh                    # curl / docker / ptr / selftest 四种模式
├── tests/
│   ├── test_core.py               # 缓存边界 + 围栏/迟到刷新/NXDOMAIN 单测（FakeClient）
│   ├── test_api.py                # TestClient：健康检查/演示页/422/缓存结构
│   ├── test_ptr_state.py          # PTR QNAME 解析、归属选择/失败保留/解除/恢复规则单测
│   └── test_ptr_api.py            # 进程内真实 UDP + HTTP：PTR 应答/排队换归属/排空确认
└── reports/selftest-report.json   # 最近一次 selftest 机器可读报告（生成产物，gitignore）
```

---

## 4. 快速开始

### 4.1 Docker Compose（推荐）

```bash
docker compose up -d --build
# 等待两个 healthcheck 通过（约 10~20s）
docker compose ps

# 交互式演示页
open http://localhost:8080/demo        # 或 http://localhost:8080/

# 命令行 curl 编排演示（健康检查→正常查址→缓存→超时回退→撤名在途→NXDOMAIN）
./scripts/demo.sh curl                 # 默认 PROXY_URL=http://127.0.0.1:8080
# 或一条命令完成 compose 启动 + 演示：
./scripts/demo.sh docker

# PTR 归属演示：用 curl 改归属，并由服务端对权威端发真实 UDP PTR
# （compose 栈会容错复用已启动的容器；裸跑时用 AUTH_DNS_PORT_HOST 指定 UDP 端口）
./scripts/demo.sh ptr

# 直接对权威 UDP 端做 dig（宿主机映射 15353 -> 容器 5353/udp）
dig @127.0.0.1 -p 15353 print.campus.local A
dig @127.0.0.1 -p 15353 revoke.inflight.campus.local A   # 撤名后 status: NXDOMAIN
dig @127.0.0.1 -p 15353 -t PTR 10.70.0.12                # 约定的唯一打印域名
dig @127.0.0.1 -p 15353 -t PTR 12.0.70.10.in-addr.arpa   # 传统反向形式，同样可用

docker compose logs -f print-proxy auth-dns
docker compose down
```

端口：代理 API/演示页 **8080**；权威管理面 **8081**；权威 DNS UDP 容器内 5353，宿主机 **15353/udp**。

### 4.2 本地裸跑（无 Docker，已在本环境实测）

需要 Python 3.11+（开发验证用 3.11.2）：

```bash
python3 -m venv .venv && source .venv/bin/activate   # 若系统无 ensurepip 见下方说明
pip install -r requirements.txt
pip install -r requirements-dev.txt                  # 仅跑测试需要

# 一键端到端自测：自动选空闲端口拉起 auth 与 uvicorn 子进程并跑完 79 项检查
python scripts/selftest.py
# 报告：reports/selftest-report.json；服务日志在脚本打印的临时目录

# 或手动起两个服务（两个终端）：
ZONE_FILE=$PWD/examples/zone.json \
PROXY_INTERNAL_URL=http://127.0.0.1:8080 \
python -m app.auth_dns.server &

AUTH_DNS_HOST=127.0.0.1 AUTH_DNS_PORT=5353 \
AUTH_ADMIN_URL=http://127.0.0.1:8081 \
uvicorn app.proxy.main:app --host 127.0.0.1 --port 8080

./scripts/demo.sh curl
AUTH_DNS_PORT_HOST=5353 ./scripts/demo.sh ptr   # 指向裸跑权威 UDP（AUTH_DNS_PORT 实际值）
pytest -q
```

环境变量：`AUTH_DNS_HOST/PORT`（代理找权威 UDP）、`AUTH_ADMIN_URL`（代理找权威管理面）、
`STALE_WINDOW_SECONDS`（默认 30）；权威端 `DNS_HOST/DNS_PORT`、`ADMIN_HOST/ADMIN_PORT`、
`ZONE_FILE`、`DEFAULT_DELAY`、`PROXY_INTERNAL_URL`（撤名 webhook 回代理地址）。

> 无 pip/ensurepip 的精简 Debian 环境（本交付沙箱即是）：可 `apt install python3-venv python3-pip`，
> 或 `python3 -m venv /tmp/pp-venv --without-pip` 后用官方 `get-pip.py` 引导，再
> `/tmp/pp-venv/bin/pip install -r requirements.txt -r requirements-dev.txt`。
> 本 README §7 的全部实测均在该 venv（Python 3.11.2）中完成。

---

## 5. API 说明

### 5.1 查询 A 记录

`GET /v1/a/{domain}?timeout=2.0&refresh=false`

`POST /v1/query`

```json
// request
{ "domain": "print.campus.local", "timeout": 2.0, "refresh": false }
```

`timeout`：**本次调用**的最长等候秒数，范围 0.05–30，默认 2.0；并发请求各自独立计时。
`refresh=true`：跳过新鲜缓存强制向权威查询（超时语义与陈旧回退规则不变）。

响应（成功示例，缓存命中）：

```json
{
  "domain": "print.campus.local",
  "result": "ok",                 // ok | nxdomain | timeout | revoked | error
  "source": "cache",             // authoritative | cache | stale_fallback | null
  "answers": ["10.20.0.11", "10.20.0.12"],
  "reason": null,                // dns_timeout | nxdomain | domain_revoked | stale_after_timeout | ...
  "message": "缓存未过 TTL，直接答复",
  "timeout_seconds": 2.0,
  "elapsed_seconds": 0.007,
  "ttl": 30,
  "ttl_remaining_seconds": 29.993,
  "age_seconds": 0.007,
  "stale_age_seconds": null,
  "epoch": 0
}
```

超时回退示例：`result=ok, source=stale_fallback, answers=[...], stale_age_seconds=0.706`，
`message` 注明使用了过期多久（≤30s）的地址。

失败示例（无陈旧可用）：

```json
{ "domain": "timeout.only.campus.local", "result": "timeout", "source": null,
  "answers": [], "reason": "dns_timeout",
  "message": "权威端在 0.40s 内未应答，且没有过期不超过 30s 的缓存地址可回退",
  "elapsed_seconds": 0.403 }
```

撤名围栏（调用仍在等待时旧回包到达）：`result="revoked", reason="domain_revoked", answers=[]`。

参数非法返回 HTTP 422（域名正则、IP、timeout 边界）。交互式文档：`http://localhost:8080/docs`（OpenAPI 已核对，15 个业务路径全部注册）。

### 5.1b 按 IPv4 反查 PTR（真实 UDP）

`GET /v1/ptr/{ipv4}?timeout=2.0&reverse=false`

`reverse=false`（默认）时 QNAME 直接是字面 IP（`10.70.0.12`，即 `dig -t PTR 10.70.0.12` 的形式）；
`reverse=true` 时 QNAME 为 `12.0.70.10.in-addr.arpa`。服务端对权威端发真实 UDP PTR 查询，不被 A 缓存影响。

```json
{ "address": "10.70.0.12", "qname": "10.70.0.12", "rcode": 0,
  "result": "ok", "owners": ["printer-b.campus.local"],
  "answer": "printer-b.campus.local", "parsed_address": "10.70.0.12" }
```

无归属/已解除时为 `rcode=3, result="nxdomain", answer=null`；UDP 超时返回 HTTP 504。

### 5.2 运维与控制接口（代理 :8080）

| 方法/路径 | 作用 |
|---|---|
| `GET /healthz` | 代理健康、陈旧窗口、上游地址 |
| `GET /admin/cache` | 缓存条目（年龄/剩余 TTL/陈旧年龄）、撤名 epoch 表、全部计数、在途 DNS 数 |
| `DELETE /admin/cache/{domain}` | 手动清一条缓存 |
| `POST /admin/revoke/{domain}` | **推荐撤名入口**：协同权威撤名 + 代理纪元递增 + 清缓存；返回 epoch 与权威/webhook 结果 |
| `POST /internal/revoked/{domain}` | 权威端撤名 webhook（内部）：建围栏 + 清缓存 |
| `GET /admin/auth/state` | 透传权威区状态与计数（收包/实发/延迟在途/NXDOMAIN 等） |
| `PUT|POST /admin/auth/domains/{domain}` | 写入/更新 A 记录 `{addresses, ttl, delay?}`（delay 为该域应答延迟秒） |
| `POST /admin/auth/domains/{domain}/revoke` | 纯透传权威撤名（权威会尝试 webhook） |
| `POST /admin/auth/delay` | `{domain?, seconds}` 设置全局或单域延迟 |
| `POST /admin/auth/reset` | 重置权威区与计数 |
| `GET /v1/ptr/{ipv4}` | 反查该 IPv4 的 PTR 归属（真实 UDP 查询；见 §5.1b） |
| `GET /admin/ptr` | PTR 归属列表、每个 IPv4 的当前发布者、排队应答计数 |
| `PUT /admin/ptr/{ipv4}` | **指定唯一 PTR 域名** `{domain, delay?, await_queued?, await_timeout_seconds?}`；域名必须仍发布该地址，否则 409 且保留原归属；`await_queued` 先等该地址排队应答发完再确认 |
| `DELETE /admin/ptr/{ipv4}` | 解除该地址 PTR 归属（随后 PTR 为 NXDOMAIN） |
| `POST /admin/ptr/{ipv4}/delay` | `{seconds}` 设置该地址 PTR 应答排队延迟（演练延迟期间换归属） |

权威管理面也直接暴露在 **:8081**（`/admin/health`、`/admin/state`、`PUT|DELETE /admin/ptr/{ip}`、`POST /admin/ptr/{ip}/delay` 等同构），UDP DNS 在 **:5353**（compose 宿主机映射 15353）。权威端同时接受 A 与 PTR 查询：PTR QNAME 可用字面 IPv4 或 `in-addr.arpa`。

### 5.3 演示域名（`examples/zone.json`）

| 域名 | A 记录 | TTL | 延迟 | 用途 |
|---|---|---|---|---|
| `print.campus.local` | 10.20.0.11/12 | 30 | 0 | 正常查址、缓存命中、NXDOMAIN 清缓存 |
| `ttlshort.campus.local` | 10.20.0.99 | 2 | 0 | TTL 过期重查（自测用 1s TTL 播种） |
| `slow.print.campus.local` | 10.20.0.21 | 10 | 1.8 | 慢应答 |
| `late.refresh.campus.local` | 10.30.0.7 | 1 | 1.2 | 超时回退 + 晚到刷新 |
| `concurrent.campus.local` | 10.40.0.9 | 60 | 1.0 | 并发独立计时 |
| `revoke.inflight.campus.local` | 10.50.0.31 | 60 | 2.2 | 撤名时旧回包在途（超时路径） |
| `printer-a.campus.local` | 10.70.0.11/12 | 30 | 0 | 共用地址的发布者 A |
| `printer-b.campus.local` | 10.70.0.12 | 30 | 0 | 共用地址的发布者 B |
| `press.room.campus.local` | 10.70.0.12 | 30 | 0 | 共用地址的发布者 C |

种子另含一条 PTR 归属：`10.70.0.12 → printer-b.campus.local`（`ptr_owners` 字段；加载时按当前 A 记录校验）。

---

## 6. 自测与演示怎么跑

- **`python scripts/selftest.py`**：自包含端到端测试。自动用空闲端口启动 `app.auth_dns.server` 与
  `uvicorn app.proxy.main:app` 两个**真实交付进程**，用真实 UDP/HTTP 跑完 11 组共 79 项断言，
  控制台彩色 PASS/FAIL，写 `reports/selftest-report.json`，全部通过退出码 0。
- **`pytest -q`**：48 项快速测试（缓存 30s 边界、围栏两种时序、迟到刷新、NXDOMAIN 驱逐、
  新鲜缓存短路、PTR QNAME 解析与归属规则、进程内真实 UDP PTR 应答/排队换归属/排空确认、
  TestClient API 校验/演示页）。
- **`./scripts/demo.sh docker`**：Compose 起栈后执行 curl 编排；**`./scripts/demo.sh curl`**
  对已运行栈演示；**`./scripts/demo.sh ptr`** 用 curl 改 PTR 归属并由服务端发真实 UDP PTR
  （延迟期间换归属、排空确认、移除地址/撤名解除、恢复 A 后重新指定、无归属 NXDOMAIN）；
  浏览器打开 `/demo` 可点按“一键场景”，页面内有实时日志、来源徽标、缓存/区状态/PTR 表和控制表单。

---

## 7. 实测结果（本环境真实执行记录）

环境：Linux 6.8 / Python 3.11.2（venv），依赖 fastapi 0.165.1、uvicorn 0.55.0、dnslib 0.9.26、
httpx 0.29.0、pytest 9.2.0。沙箱内**无 docker/podman 二进制与守护进程**，故 Compose 未实际 `up`；
但 compose YAML 已用 PyYAML 解析校验，且两个容器命令（`python -m app.auth_dns.server`、
`python -m uvicorn app.proxy.main:app`）均以相同解释器/参数在本机真实启动并通过全部场景。

### 7.1 单元/API 测试

```
$ pytest -q
................................................                         [100%]
48 passed, 2 warnings in 4.31s
```

（warning 仅为 pytest-asyncio 循环作用域与 Starlette 对 httpx TestClient 的弃用提示，不影响结果。）

### 7.2 端到端自测（连续两次，结果一致）

```
$ python scripts/selftest.py
== SUMMARY: 79 passed, 0 failed (79 checks)
$ python scripts/selftest.py
== SUMMARY: 79 passed, 0 failed (79 checks)
```

第一次运行关键实测数据（节选，完整见 `reports/selftest-report.json` 与运行日志）：

- 正常查址：`source=authoritative`，两条 A 全返回，API `elapsed=0.0008s`，端到端墙钟 0.004s；
  直连 UDP 权威端同样得到两条 A。
- 缓存命中：第二次 `source=cache`，`ttl_remaining=59.993`；权威查询计数 `2 -> 2`（零上游）。
- TTL 过期（ttl=1，sleep 1.3s）：再查 `source=authoritative`，权威计数 `3 -> 4`。
- 超时回退：0.4s 超时调用返回 `source=stale_fallback`，`stale_age_seconds=0.706`，
  API 耗时 0.4013s / 墙钟 0.405s；晚到回包刷新后缓存条目 `age=0.028, ttl_remaining=0.972`，
  随后查询 `source=cache`。
- 纯超时无陈旧：`result=timeout/reason=dns_timeout`，墙钟 0.403s；1.5s 延迟的有效回包晚到后
  缓存出现 `10.60.0.5`（`age=0.03`），再查 cache 命中，`late_cache_refreshes` 计数正确。
- 并发三调用（timeout 0.35/0.7/2.0，权威延迟 1.0s）实测墙钟
  **0.356s / 0.707s / 1.007s**：前两个 timeout 无地址，第三个 authoritative 返回；
  两个短超时耗时差 `e1-e0=0.351s`（与各自超时差 0.35s 吻合），证明各自计时。
- NXDOMAIN 清缓存：协同撤名返回 `epoch=1` 且权威 webhook `delivered=true`；缓存立即无该域；
  代理查询 `result=nxdomain/source=authoritative`；直连 UDP rcode=3。
- **撤名在途 9a（调用已超时）**：Q（timeout=0.8）在 t≈0.4s 撤名时权威 `delayed_in_flight=1`；
  原调用 `elapsed=0.8002` 返回 timeout 且 answers 空；等待 2.3s 旧包到达后缓存无该域、
  `fenced_drops=1`；延迟清零后新查询 NXDOMAIN，旧地址 `10.50.0.31` 全程未返回/未缓存。
- **撤名在途 9b（调用仍在等待）**：延迟 1.2s 的旧回包到达时调用未超时，返回
  `result=revoked/reason=domain_revoked`、answers 空，墙钟 1.205s；`fenced_while_waiting=1`，缓存无条目。
- 校验/UI：空格域名与越界 timeout 均 422；`/healthz` 200；`/demo` 200（含中文标题）；
  演示页内联 JS 通过 `node --check`，16 个 onclick 处理函数全部有定义；`/docs` 200，`/openapi.json` 含全部业务路径。
- **PTR 无归属**：`printer-a`/`printer-b` 均发布 `10.70.0.12` 时，`/admin/ptr` 无 owner；真实 UDP
  PTR（字面 IP 与 `in-addr.arpa`）均 `rcode=3`、无 answers。
- **PTR 指定成功**：`PUT /admin/ptr/10.70.0.12 {domain: printer-b}` 返回 owner=printer-b；两种 QNAME
  的 UDP PTR 均返回 `printer-b.campus.local.`。
- **指定失败保留原归属**：指定区内不存在的域名 → 409 `domain_unknown`；把 `printer-b` 的 A 记录改成
  别地址后再指定 → 409 `address_not_published`；两次 `previous_owner=printer-b` 不变，UDP PTR 照旧。
- **延迟期间换归属（核心）**：PTR 排队延迟 1.2s 后发出一条 PTR 查询（`queued_replies=1`）；排队中
  指定 `10.70.0.11→printer-b` 的 PTR 立即答复、`printer-a` 的 A 查询立即返回两条地址；把
  `10.70.0.12` 从 printer-b 改指 printer-a；排队旧查询仍返回 `printer-b.campus.local.`；延迟清零后的
  新查询返回 `printer-a.campus.local.`。
- **排空后确认**：`10.70.0.21`（`queue.owner` 与 `queue.alt` 共用）排队 0.8s 后发查询；
  `PUT ... {domain: queue.alt, await_queued: true}` 实测等待 **0.55s** 后 200 确认；排队旧查询仍答
  `queue.owner.campus.local.`，确认后新查询答 `queue.alt.campus.local.`。另一个地址仍在排队时对它
  做 `await_queued` 也成功（仅等待目标地址），且该地址排队计数未变。
- **移除地址 / 撤名解除**：从 printer-a 移除 `10.70.0.12` → PTR NXDOMAIN、`/admin/ptr` 无该地址；
  恢复 A 记录后仍 NXDOMAIN（需重新指定），重新指定后恢复；协同撤名 printer-a 后，其名下
  `10.70.0.11`、`10.70.0.12` 的 PTR 均 NXDOMAIN。

### 7.3 `scripts/demo.sh curl` 对默认端口栈（8080/8081/5353）实测

完整跑通两轮。第一轮发现**演示脚本自身**的轮询 grep 模式与 FastAPI 紧凑 JSON（冒号后无空格）
不匹配，导致空轮询约 3s、使 ttl=1 的刷新条目再次过期、第 4 步末查走了权威（产品行为本身由
selftest 证明正确）；已把轮询改为 Python JSON 解析并复验第二轮，关键序列变为：

```
step2 正常查址      source=authoritative
step3 立即再查      source=cache
step4 预置          source=authoritative (elapsed≈1.2s)
step4 0.4s 超时查   source=stale_fallback, stale_age_seconds=0.721
step4 缓存轮询结果  late_cache_refreshes=1（刷新条目 stale_age=0.0）
step4 再查          source=cache  ✅（修复前此处误为 authoritative）
step5 撤名确认      epoch=1, webhook delivered=true（auth-webhook epoch=1）
step5 原 0.8s 调用  result=timeout, source=null, answers=[]
step5 旧包到达后    fenced_drops=1，缓存无 revoke.inflight 条目
step5 新查询        result=nxdomain, source=authoritative
DEMO_EXIT=0
```

### 7.4 `scripts/demo.sh ptr` 对真实本机栈（代理 8080 / 权威管理 8081 / UDP 15353）实测

沙箱无 docker，因此用与 compose 相同的启动命令裸跑两个进程（权威 `ZONE_FILE=examples/zone.json`、
`DNS_PORT=15353`、`PROXY_INTERNAL_URL=http://127.0.0.1:8080`；代理 `AUTH_DNS_PORT=15353`），
全流程跑通两遍，关键序列：

```
step1 播种 3 个发布者      publishers=[press.room, printer-a, printer-b]（均含 10.70.0.12）
step1 无归属 PTR          /v1/ptr → rcode=3 nxdomain（真实 UDP）
step2 指定 printer-b      owner=printer-b（200）
step2 UDP PTR 字面 IP     /v1/ptr → printer-b，rcode=0
step2 UDP PTR in-addr     /v1/ptr?reverse=true → printer-b，rcode=0
step3 指定 late.refresh   409 address_not_published，previous_owner=printer-b；随后 PTR 仍 printer-b
step4 延迟 1.5s + 排队    queued_replies=1（排队期间 10.70.0.11 PTR 立即答 printer-a、printer-a A 查询立即返回两条）
step4 排队中改指 printer-a 200 previous_owner=printer-b
step4 排队旧查询          仍返回 printer-b（发送时归属快照）
step4 新查询              返回 printer-a
step5 移除 10.70.0.12     PTR NXDOMAIN；恢复 A 后仍 NXDOMAIN；重新指定后恢复 printer-a
step6 撤名 printer-a      printer-a 名下 10.70.0.11 / 10.70.0.12 PTR 均 NXDOMAIN
```

第一轮曾发现演示脚本自身的问题并已修复：步骤 4 的对照 PTR 原先没有先给 `10.70.0.11` 指定归属，
看起来像“排队阻塞了它”（输出是 NXDOMAIN）；改为先指定（`printer-a` 发布该地址）后，第二轮该步
正确返回 `printer-a.campus.local`。产品侧的排队隔离由 selftest/`pytest` 独立断言，不依赖脚本。

交付前核对：`bash -n scripts/demo.sh` 通过；`python -m compileall app scripts tests` 通过；
`docker-compose.yml` YAML 解析通过且含两个服务；`git status` 确认新增文件均在 `app/ scripts/ tests/ examples/`、
`Dockerfile`、`docker-compose.yml`、`requirements*.txt`、`pytest.ini`、`README.md`、`.gitignore`
（`reports/selftest-report.json` 为 gitignore 的生成物）。

---

## 8. 已实现清单与未完成项 / 限制

### 已实现

- 完整可运行的双服务系统（FastAPI 代理 + dnslib UDP 权威 + 各自管理/控制面），单镜像双角色，
  Docker Compose 含健康检查、依赖顺序、UDP 端口映射、种子区挂载与重启策略。
- 全部要求的缓存/超时/陈旧回退/晚到刷新/NXDOMAIN 驱逐/撤名纪元围栏语义，且围栏同时覆盖
  “调用已超时”和“调用仍在等待”两条路径；撤名支持代理协同入口与权威直撤 + webhook 两种触发。
- 按调用独立超时与真实并发（asyncio 单 loop、txid 分发、shield 解耦等待与收包）。
- 结构化响应（结果码 + 来源标签 + 原因 + 耗时/TTL/陈旧年龄/纪元）、OpenAPI/Swagger、
  交互式中文演示页、curl 编排脚本、79 项端到端自测、48 项 pytest 与 JSON 报告。
- **PTR 归属管理**：权威管理面 `PUT|DELETE /admin/ptr/{ip}`、`POST /admin/ptr/{ip}/delay`、`GET /admin/ptr`；
  从实时发布者中限定唯一目标，失败保留原归属，移除地址/撤名释放，恢复 A 需重新指定；无归属 NXDOMAIN；
  延迟排队的 PTR 回包按收包时归属快照答复（含“排空后再确认”）。权威端 UDP 同时服务 A 与 PTR，
  QNAME 支持字面 IPv4 与 `in-addr.arpa`；代理侧 `GET /v1/ptr/{ip}` 可发出真实 UDP PTR 反查。
- 输入校验（域名形态、IP、timeout/TTL/延迟范围）、CORS、日志、未捕获异常 JSON 化。

### 未完成 / 已知限制（如实说明）

1. **本沙箱没有 Docker/Compose 可执行程序与守护进程**，因此 `docker compose build/up`
   未在本机实际执行；已通过 YAML 校验、依赖安装（同版本 requirements）和逐条运行容器内启动命令
   （`python -m app.auth_dns.server`、`uvicorn app.proxy.main:app`）等价验证。在有 Docker 的环境
   首次 `docker compose up -d --build` 需联网拉 `python:3.12-slim` 与 PyPI 依赖。
2. 仅实现 **A 记录与 IPv4 PTR**（任务范围）；AAAA/其他 qtype 返回 NOERROR 空答，未有 IPv6 PTR、
   完整 DNS 区传输、DNSSEC、EDNS/大报文与 TCP DNS。PTR 归属是**显式管理**的（不自动从 A 记录推导），
   同一 IPv4 只允许一个归属；共享地址的其他域名不会自动轮换。
3. 状态为**内存态**：重启后区数据（含 `ptr_owners`）由 `examples/zone.json` 重新种子，运行期通过
   管理面写入的记录、PTR 归属/排队延迟、缓存与撤名纪元不持久化（演示用途；生产需接持久化/配置中心）。
4. 管理接口与内部 webhook **无鉴权/TLS**，且 Compose 把 8081 与 15353/udp、8080 映射到宿主机；
   仅限可信演示网络，生产应加认证、网络隔离与 HTTPS。
5. 未做 uvicorn 多 worker 部署（多进程下缓存/纪元不共享）；当前为单 worker asyncio，
   与自测/Compose 配置一致。
6. 延迟调度基于 `loop.call_later` 的软定时，高负载下实际发送会有轻微抖动（实测误差毫秒级）；
   自测断言均留了宽容差。
7. 未编写基于真实浏览器的自动化 UI 测试；演示页通过 JS 语法检查、处理函数绑定核对，
   其后端调用序列由 selftest/demo.sh 等价覆盖。

---

## 9. 复现实验的最短路径

```bash
# 有 Docker：
docker compose up -d --build && ./scripts/demo.sh curl
# 无 Docker（本环境验证方式）：
python -m pip install -r requirements.txt   # 建议先建 venv
python scripts/selftest.py                  # 期望：79 passed, 0 failed
pytest -q                                   # 期望：48 passed
```

PTR 演示（compose 栈）：

```bash
docker compose up -d --build
./scripts/demo.sh ptr                      # curl 改归属 + 服务端真实 UDP PTR
# 也可直接 dig（宿主机 15353/udp）：
dig @127.0.0.1 -p 15353 -t PTR 10.70.0.12
# 改归属：
curl -X PUT http://127.0.0.1:8080/admin/ptr/10.70.0.12 \
     -H 'Content-Type: application/json' \
     -d '{"domain":"printer-a.campus.local"}'
# 排空该地址已排队应答后再确认：
curl -X PUT http://127.0.0.1:8080/admin/ptr/10.70.0.12 \
     -H 'Content-Type: application/json' \
     -d '{"domain":"printer-b.campus.local","await_queued":true,"await_timeout_seconds":3}'
```
