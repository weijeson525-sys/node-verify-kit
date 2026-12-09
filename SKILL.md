# Node Verify Kit / 节点核验包

> Version / 版本：v1.0（2026-12-10）
> A single toolkit that verifies a node from both ends: the endpoint it
> exposes and the browser it runs. No credentials are needed or used by
> any tool in this kit.
> 一套从两头验节点的工具包：验它暴露的端点，也验它跑的浏览器。本包
> 任何工具都不需要、也不使用任何凭据。

## What it is / 是什么

Node Verify Kit merges two lab-proven toolsets into one node-verification
workflow for the fleet:

- **Protocol Fingerprint Kit** (skeet L3, 22 rounds): identify an unknown
  listener without credentials, detect whether the operator swapped the
  server, and locate which layer a connection fails on.
- **CloakBrowser** (39 rounds): a human-looking browser stack, a
  seven-site detection suite, a single-shot exit probe, and
  desensitization rules for logs.

Use it when a node is captured (screening) or accepted into the fleet
(acceptance): run the endpoint checks first, then the browser checks,
then the exit probe, and scrub everything before it lands on disk.

节点核验包把两套实验室验过的工具并成一条舰队节点验证工作流：

- **协议指纹包**（skeet L3，22 轮）：不用凭据认陌生监听器、发现服务
  器是否被偷换、定位连接卡在哪一层。
- **CloakBrowser**（39 轮）：像真人的浏览器栈、七站检测套件、单次
  出口探针、日志脱敏规则。

抓节点（筛选）或接节点入舰队（接纳）时用：先验端点，再验浏览器，
再探出口，最后脱敏落证据。

## Part 1 — Endpoint identification / 一、端点识别

Four fingerprint tools, plus a pipeline that runs them in order.
Fingerprint scripts live in `scripts/`; on GCP w02-host the same four
tools run under deploy names (`tls_cert_fp.sh`, `http_empty_fp.sh`,
`quic_vn_trigger.py`, `port_layers.sh`) with the pipeline
`fingerprint-verify.sh`.

四件指纹工具，外加一个按顺序跑它们的流水线。脚本在 `scripts/`；
GCP w02-host 上同一套工具用运行版名字（`tls_cert_fp.sh`、
`http_empty_fp.sh`、`quic_vn_trigger.py`、`port_layers.sh`）加流水线
`fingerprint-verify.sh`。

### Tool 1.1 — TLS certificate fingerprint / TLS 证书指纹

`scripts/tls_fingerprint.sh HOST PORT [SNI ...]`

Fetch the certificate and compare six items verbatim across hosts and
periods: subject, issuer, validity, SHA-256 fingerprint, TLS version,
Verify result. Zero changes across T1 and T2 (≥30 minutes apart) means
the same server and the same certificate; any change shortens the
re-check interval and requires a per-item diff.

取证书，逐项比对六项：主体、签发者、有效期、SHA256 指纹、TLS 版本、
Verify 值。T1 与 T2（间隔 ≥30 分钟）0 变化才是同一台服务；有变化
就缩短复查间隔并逐项比对。

Answers: is this the same server I measured before, or has the operator
swapped it behind the same address?
回答：这是我之前测过的同一台服务器，还是运营商在同一地址后换了服务器？

### Tool 1.2 — HTTP empty-service fingerprint / HTTP 空服务指纹

`scripts/http_fingerprint.py`

A Go `net/http` empty service is recognised by a group of responses,
not one: `OPTIONS *` returns 200; other requests return 404 with an
empty body; `CONNECT` returns 404; the 400 response bytes match the Go
source byte for byte; ALPN is `h2` only; HTTP/2 SETTINGS has 6 items.
Plaintext variant: a known Host returns 404 with a 19-byte body; an
unknown Host returns 400 with 13 bytes (`Invalid Host`); an IP-literal
Host returns 400; a missing Host returns 400 with 45 bytes. Response
headers carry `nosniff` and no `Server` header. The HTTP/3 variant
(UDP 8443): 12/12 QUIC handshakes succeed, 12/12 are 404 with the
19-byte Go default NotFound body.

Go `net/http` 空服务靠一组响应认，不靠一条：`OPTIONS *` 回 200；
其他请求回 404 空正文；`CONNECT` 回 404；400 响应字节与 Go 源码逐
字节一致；ALPN 只有 h2；HTTP/2 SETTINGS 为 6 项。明文版：已知 Host
回 404、19 字节；未知 Host 回 400、13 字节（`Invalid Host`）；IP 字
面量 Host 回 400；缺 Host 回 400、45 字节；响应头有 nosniff、无
Server 头。HTTP/3 版（UDP 8443）：12 次握手全过、12 次 404、19 字节。

Answers: is this listener a proxy, or an empty service with no
registered routes? An empty service and a proxy have completely
different response shapes, and no credential is needed to tell them
apart.
回答：这个监听器是代理，还是没有注册路由的空服务？空服务和代理的
响应形态完全不同，不用凭据就能分清。

### Tool 1.3 — QUIC Version Negotiation trigger / QUIC VN 触发构造

`scripts/quic_vn_probe.py {local|calib|target IP}`

To test whether UDP 443 has a QUIC listener, send a Version
Negotiation trigger packet first, not a handshake: version field
`0x12345678` (the value `0x00000000` is invalid and the server will
ignore it), DCID 8 bytes, SCID 8 bytes, token length 0, total length
1200 bytes. Calibrate every round against Cloudflare and Google:
calibration must be 2/2 before a negative result on the target counts
as evidence. If calibration fails on a leg, that leg is an egress
problem, not a server result.

测 UDP 443 有没有 QUIC 监听器，先发 Version Negotiation 触发包，
不是握手：version 填 `0x12345678`（`0x00000000` 是无效值，服务器会
忽略），DCID 和 SCID 各 8 字节，token 长度 0，总长 1200 字节。每轮
先拿 Cloudflare 和 Google 做阳性校准，校准 2/2 通过那一轮才作数。
校准失败的那条腿是出口问题，不是服务器结果。

Answers: is UDP silent because nothing listens, or because my packet
never left my own network?
回答：UDP 没声，是因为没监听，还是因为我的包根本没发出去？

### Tool 1.4 — Layered 443 probe / 443 三层分层探测

`scripts/layered_443_probe.py`

Peel one port in three layers, in order: (1) TCP layer: connect only.
(2) TLS layer: send a ClientHello (three SNI variants), record only
the certificate, version, ALPN, and handshake result. (3) HTTP layer:
send `GET /` and `OPTIONS *` only, record status code, response
headers, and body md5. Stop when a layer fails. A typical dead-service
result is TCP 20/20 connected, TLS handshakes failing immediately
after ClientHello with no certificate, and HTTP probes returning empty
responses with no status code.

按顺序剥三层：(1) TCP 层：只看接通。(2) TLS 层：发 ClientHello
（三种 SNI 各试一次），只记证书、版本、ALPN、握手结果。(3) HTTP
层：只发 GET 根路径和 OPTIONS 星号，记状态码、响应头、正文 md5。
哪层失败就停在那层。典型死服务结果：TCP 20/20 通，TLS 握手后立刻
EOF、无证书，HTTP 全是空回应。

Answers: which layer is the connection actually stuck on?
回答：连接到底卡在哪一层？

### Pipeline / 流水线

`scripts/fingerprint-verify.sh HOST PORT`
`scripts/fingerprint-verify.sh ENDPOINTS_FILE` (one `HOST:PORT` per line)
`scripts/fingerprint-verify.sh --tls HOST PORT`

Runs the four tools in order per endpoint and prints one JSON verdict
line per endpoint (cert/http/quic/layers + overall pass/fail + log
path). Exit 0 if every endpoint passes, else 1. Per-endpoint logs
under `/tmp/fp-verify-<timestamp>/`. This is the entry point for
URnetwork screening and acceptance — no manual step-by-step runs.

按顺序对每个端点跑四件工具，每端点输出一行 JSON（cert/http/quic/
layers + 总 verdict + 日志路径）。全部通过 exit 0，否则非 0。详细
日志在 `/tmp/fp-verify-<时间戳>/`。这是 URnetwork 筛选和接纳的入口，
不用手动一件一件跑。

## Part 2 — Browser verification / 二、浏览器验证

### 2.1 Browser stack / 浏览器栈

The human-looking browser is an environment, not a script in this kit:

- `botasaurus-driver 4.0.101` + rebrowser patch + real Chrome 158.
- `--enable-unsafe-swiftshader`: restores WebGL as SwiftShader soft
  rendering where the automation layer removed the flag; the renderer
  matches SwiftShader byte for byte, so ordinary sites cannot tell it
  is automated.
- Reference environment:
  `~/workspace/rea-project/.worktmp/cloakbrowser-parse-20261208/rounds/r7-t3-logs/venv-botasaurus/`
  (also usable: Patchright 1.64.4 + real Chrome 158, Xvfb headed,
  via `scripts/own_chromium_v36.py`).

改装浏览器是一套环境，不在本包放脚本：

- `botasaurus-driver 4.0.101` + rebrowser 补丁 + 真 Chrome 158。
- `--enable-unsafe-swiftshader`：把自动化层删掉的开关加回来，让
  WebGL 走 SwiftShader 软渲染，渲染器与 SwiftShader 逐字节一致，
  普通网站查不出是程序。
- 参考环境：
  `~/workspace/rea-project/.worktmp/cloakbrowser-parse-20261208/rounds/r7-t3-logs/venv-botasaurus/`
  （也可用 Patchright 1.64.4 + 真 Chrome 158、Xvfb headed，走
  `scripts/own_chromium_v36.py`）。

Two known pitfalls — do not re-discover them:

- Upstream `Browser.create()` is broken; do not call it.
- `Tab.evaluate` needs an explicit `return` in the evaluated code,
  and main-world reads must use `isolated_context=False` (the default
  isolated context makes `window.turnstile` read as `undefined`).

两个已知坑，别再踩：

- 上游 `Browser.create()` 是坏的，不要调它。
- `Tab.evaluate` 要在被执行代码里加 `return`；主世界读取必须用
  `isolated_context=False`（默认隔离上下文会把 `window.turnstile`
  读成 `undefined`）。

### 2.2 Detection suite / 检测套件

`scripts/own_chromium_v36.py` + `scripts/test_detection_v36.py`
(current version v36; R39)

Seven-site check-up for one node ("browser + exit"): local self-test,
rebrowser-bot-detector, CreepJS, Sannysoft, FingerprintJS demo,
Turnstile demo, BrowserScan. One run tells whether the node can pass
anti-bot detection at all.

对一个节点（“浏览器 + 出口”）做七站体检：本地自测、rebrowser、
CreepJS、Sannysoft、FingerprintJS、Turnstile、BrowserScan。跑一遍就
知道这个节点到底能不能过反爬。当前最新 v36（R39）。

Usage / 用法：

```bash
xvfb-run -a <venv-patchright>/bin/python scripts/test_detection_v36.py \
  --group v36 [--ca-import off|on] [--settle 180] [--sites ...]
```

Output: per-site raw text + `summary.json` under
`rounds/r39-own-version-v36/`.
输出：每站 raw 文本 + `summary.json`，在 `rounds/r39-own-version-v36/` 下。

Key rules baked into v36 (do not weaken them):

- Settle default 180s; FingerprintJS alone has a 600s cap plus a 60s
  grace after its agent/CDN request completes.
- Sannysoft settle: break only after passed>0 or failed>0 AND the
  (passed, failed, ok, PHANTOM, length-bucket) tuple is unchanged for
  ≥30s wall clock; failed>0 with passed==0 stable ≥60s is recorded as
  `partial/stuck` (not `fail`) and triggers one reload retry; a settle
  timeout with body length <500 is `not loaded`, not pass/fail.
- Turnstile verdict: `window.turnstile` readable AND (CDP pierce finds
  ≥1 iframe OR the `cf-turnstile-response` input has a value).
  `querySelectorAll('iframe')>0` alone is not a pass.

v36 已钉死的关键规则（不要放宽）：

- settle 默认 180 秒；FingerprintJS 单独 600 秒上限，agent/CDN
  请求完成后另给 60 秒宽限等 visitor ID。
- Sannysoft 收敛：passed>0 或 failed>0 触发后，(passed, failed,
  ok, PHANTOM, 长度桶）连续 ≥30 秒墙钟无变化才 break；failed>0 且
  passed==0 稳定 ≥60 秒记 `partial/stuck`（不记 fail），触发一次
  重载后再采样；settle 超时仍长度 <500 记 `not loaded`，不记
  pass/fail。
- Turnstile 判据：`window.turnstile` 可读 且（CDP pierce 到 ≥1 个
  iframe 或 `cf-turnstile-response` 输入框有值）。只凭
  `querySelectorAll('iframe')>0` 不算过。

## Part 3 — Exit probe / 三、出口探测

`scripts/purity-check.py [--log <path>]` / `scripts/purity-check.py --selftest`

Single-shot, low-frequency region probe: one request through the
local `:18080` proxy to ip-api, asking only for
`status,timezone,city,regionName,country,isp,as`. It never requests
the `query` field, so the response never contains the exit IP; the raw
body is parsed in memory and discarded immediately, never saved and
never printed; only whitelisted fields are output:

`TZ=<tz>|CITY=<city>|REGION=<region>|COUNTRY=<country>|ISP=<isp>|ASN=<as-number>|SRC=ip-api-via-18080`

单次低频地区探针：经本地 `:18080` 代理向 ip-api 发一次请求，只问
`status,timezone,city,regionName,country,isp,as` 六个字段。不请求
`query` 字段，响应本身就不含出口 IP；原始响应体只进内存解析、随
后立即丢弃，永不落盘、永不打印；只输出白名单字段：

`TZ=<时区>|CITY=<城市>|REGION=<地区>|COUNTRY=<国家>|ISP=<运营商>|ASN=<ASN 号>|SRC=ip-api-via-18080`

Rules / 铁律：

- Single shot, no retry. Timeout, non-200, or non-success is recorded
  as `unverified` (fallback-default) — never brute-force, never guess
  the region.
- `--selftest` runs offline and verifies the whitelist rendering
  (including that a sample response containing an IP is stripped).
- No registration, no payment, no card, no boss account, no login to
  any account. Exit IP full values and key/claim full values are never
  written to any file, log, or report.
- 单次探测，无重试；超时、非 200、非 success 一律记 `unverified`
  （fallback-default），不硬刷、不猜地区。
- `--selftest` 离线自检，验证白名单渲染（含 IP 的样例响应也被剥离）。
- 免注册、免付费、不绑卡、不碰老板账号、不登录任何账号；出口 IP
  全值、key/claim 完整值严禁写入任何文件、日志、报告。

## Part 4 — Desensitization / 四、数据脱敏

Scrub before any log or evidence lands on disk. Rules proven over
R33–R38 full data with 0 residue:

- `dpl=` values: keep only the first 12 characters as prefix.
- Agent `q=` values: redact.
- Agent path first segment: redact.
- FingerprintJS request-ID segments (`api.fpjs.io/...`, `q=` IDs,
  long token segments): redact.
- Visitor IDs in raw text: keep only the first 12 characters
  (`vid[:12] + "…<redacted>"`).

日志落盘前先 scrub。R33–R38 全量数据已跑通 0 残留的规则：

- `dpl=` 值只留 12 位前缀。
- agent `q=` 值打码。
- agent 路径首段打码。
- FingerprintJS 请求标识段（`api.fpjs.io/...`、`q=` 请求 ID、长
  token 段）打码。
- raw 文本里的 visitor ID 只留前 12 位（`vid[:12] + "…<redacted>"`）。

## Unified workflow / 统一工作流

For a new node (screening) or a node under acceptance re-check:

1. **Identify the endpoint** (Part 1): run
   `fingerprint-verify.sh HOST PORT`. If any of cert/http/quic/layers
   fails, stop — do not spend a browser run on a dead endpoint.
2. **Verify the browser** (Part 2): run the seven-site detection suite
   against the node. A node that fails detection does not enter the
   pool; a node already in the pool gets re-checked on schedule.
3. **Probe the exit** (Part 3): run `purity-check.py` once to get the
   region/ISP/ASN, so timezone and language can be paired to the real
   exit. Low frequency, single shot.
4. **Scrub and record** (Part 4): scrub every log and evidence file
   before it lands on disk, then record the verdict.

新节点（筛选）或接纳复检时：

1. **认端点**（第一部分）：跑 `fingerprint-verify.sh HOST PORT`。
   cert/http/quic/layers 任一失败就停，别在死端点上浪费一次浏览
   器运行。
2. **验浏览器**（第二部分）：对节点跑七站检测套件。检测不过的不
   入池；已入池的按期复检。
3. **探出口**（第三部分）：`purity-check.py` 跑一次，拿地区/运营商
   /ASN，时区语言才能跟真实出口配对。低频单次。
4. **脱敏落证据**（第四部分）：所有日志证据先 scrub 再落盘，然后
   记 verdict。

## Rules / 铁律

- Never send a credential you do not own. No tool in this kit needs
  one, and none uses one.
- Never present "TCP connects" as "service is up". A port can accept
  TCP while TLS and HTTP both return nothing.
- Always run a positive control first (fingerprint tools against
  Cloudflare/Google; detection suite against a known-good node), or a
  negative result on the target is void.
- Compare fingerprints across at least two periods separated by 30
  minutes or more (T1 and T2) before concluding an endpoint is stable
  or has changed.
- Exit probe is single-shot and low-frequency. Never batch it.
- Scrub before landing on disk. Nothing sensitive reaches a file.

- 绝不发送不属于自己的凭据。本包任何工具都不需要凭据，也不用凭据。
- 绝不把“TCP 通”说成“服务在”。端口能接 TCP，TLS 和 HTTP 可能全
  是空回应。
- 先跑阳性对照（指纹工具对 Cloudflare/Google；检测套件对已知好节
  点），否则目标上的阴性结果作废。
- 指纹至少比对两个间隔 ≥30 分钟的时段（T1/T2），再断定端点稳定或
  已换。
- 出口探针单次低频，绝不批量刷。
- 落盘前先脱敏，敏感内容不进文件。

## Division of labor / 分工

- **1 号 (screening / 筛选环节)**: uses this kit to verify a
  candidate node before it goes onto the GCP qualified list. Uses it,
  does not modify it.
- **3 号 (acceptance / 接纳环节)**: after receiving the GCP qualified
  list, re-verifies each node with this kit before connecting it to
  the fleet (second confirmation). Uses it, does not modify it.
- **2 号 (tool maintenance / 工具维护)**: owns maintenance and
  modification of all scripts in this kit. 1 号 / 3 号 use only, do
  not modify.

- **1 号（筛选环节）**：节点上 GCP 合格清单之前，用本包验节点。
  只用不改。
- **3 号（接纳环节）**：收到 GCP 合格清单后、接入舰队之前，用本包
  复验每个节点（二次确认）。只用不改。
- **2 号（工具维护）**：负责本包全部脚本的维护改造。1 号 / 3 号只
  用不改。

## Update mechanism / 更新机制

- When CloakBrowser ships a new version (v37, v38, …) or the
  fingerprint kit changes, 2 号 updates this skill, then syncs the
  change to the local run copy, to GCP, and to the 525 GitHub
  `node-verify-kit` repository. Every update records its version and
  changelog below.
- Do not update only locally. A change that is not on GitHub is not
  shipped.
- CloakBrowser 出新版（v37、v38……）或指纹包有改动时，2 号改本
  skill，改完同步到本机运行版、GCP、525 GitHub 的 `node-verify-kit`
  仓库。每次更新在下方记版本号和变更。
- 只改本地不算更新。没上 GitHub 的改动等于没发出去。

### Version history / 版本历史

- v1.0 (2026-12-10): first release. Merges Protocol Fingerprint Kit
  (4 tools + pipeline) with CloakBrowser browser stack (reference
  env), detection suite v36, exit probe, and desensitization rules.
- v1.0（2026-12-10）：首版。合并协议指纹包（4 件工具 + 流水线）
  与 CloakBrowser 浏览器栈（参考环境）、检测套件 v36、出口探针、
  脱敏规则。

## Host-specific paths / 部署说明

`scripts/own_chromium_v36.py` and `scripts/test_detection_v36.py`
contain lab paths (WORKDIR, Chrome executable, CA bundle, venv,
profile directories). Adjust those paths for the deployment host; the
shipped files are the lab-canonical versions. `LocalAuthProxy` reads
proxy credentials from the `HTTPS_PROXY` environment variable at
runtime; it contains no hardcoded credential. No script in this kit
contains any credential, key, or token.

`scripts/own_chromium_v36.py` 与 `scripts/test_detection_v36.py`
含有实验室路径（WORKDIR、Chrome 可执行文件、CA bundle、venv、
profile 目录），部署到其他机器时按需调整；本包发的是实验室标准版。
`LocalAuthProxy` 在运行时从 `HTTPS_PROXY` 环境变量读代理凭据，不含
任何写死的凭据。本包没有任何脚本含有凭据、密钥或 token。

## Field record / 实战记录

- Fingerprint kit: developed during a 22-round paywall-break attack
  (Dec 2026). Identified a Go empty service behind a reachable TLS
  endpoint, distinguished a middlebox that accepts TCP from a real
  service, proved five known servers dead on 443 from two independent
  hosts, and — combined with a credential control — located a relay
  failure behind an authenticated proxy front-end whose credential
  itself was valid.
- CloakBrowser: 39 rounds. Shadow-win mechanism verified live (16
  cases, all 2026-12-09); Turnstile re-verified at R38; Sannysoft
  re-check passed in succession; desensitization rules ran 0-residue
  over R33–R38 full data.
- 指纹包：22 轮破墙攻关中沉淀（2026 年 12 月）。认出可达 TLS 端点
  后的 Go 空服务，分清“只接 TCP 的中间盒”和真服务，从两台独立主
  机证伪五台已知服务器的 443，结合凭据对照定位到已认证代理前端后
  的中继故障（凭据本身有效）。
- CloakBrowser：39 轮。影子赢机制已 live 验证（16 例，全在
  2026-12-09）；Turnstile 在 R38 续验通过；Sannysoft 复核连着过；
  脱敏规则在 R33–R38 全量数据上 0 残留。

## Sources / 来源

- Protocol Fingerprint Kit skill:
  `~/workspace/custom-skills/protocol-fingerprint-kit/`; deploy copy:
  `~/workspace/fingerprint-deploy/`; evidence:
  `~/workspace/rea-project/.worktmp/skeet-parse-20261208/`.
- CloakBrowser: `~/workspace/cloakbrowser/`; rounds and scripts:
  `~/workspace/rea-project/.worktmp/cloakbrowser-parse-20261208/`.
- 协议指纹包 skill：
  `~/workspace/custom-skills/protocol-fingerprint-kit/`；运行版：
  `~/workspace/fingerprint-deploy/`；证据：
  `~/workspace/rea-project/.worktmp/skeet-parse-20261208/`。
- CloakBrowser：`~/workspace/cloakbrowser/`；轮次与脚本：
  `~/workspace/rea-project/.worktmp/cloakbrowser-parse-20261208/`。
