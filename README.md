# Node Verify Kit / 节点核验包

> Version / 版本：v1.0（2026-12-10）

A single toolkit that verifies a node from both ends: the endpoint it
exposes and the browser it runs. No credentials are needed or used by
any tool in this kit.

一套从两头验节点的工具包：验它暴露的端点，也验它跑的浏览器。本包
任何工具都不需要、也不使用任何凭据。

## What is inside / 包含什么

| Part / 部分 | Tools / 工具 | Question it answers / 回答的问题 |
|---|---|---|
| 1. Endpoint identification / 端点识别 | `scripts/tls_fingerprint.sh`, `scripts/http_fingerprint.py`, `scripts/quic_vn_probe.py`, `scripts/layered_443_probe.py`, `scripts/fingerprint-verify.sh` (pipeline) | Is this the same server, a proxy or an empty service, and which layer is stuck? / 是同一台服务器吗，是代理还是空服务，卡在哪一层？ |
| 2. Browser verification / 浏览器验证 | Browser stack (botasaurus-driver 4.0.101 + rebrowser patch + real Chrome 158 + `--enable-unsafe-swiftshader`, reference env only), `scripts/own_chromium_v36.py`, `scripts/test_detection_v36.py` (v36) | Does this node's browser + exit pass anti-bot detection? / 这个节点的浏览器 + 出口能不能过反爬？ |
| 3. Exit probe / 出口探测 | `scripts/purity-check.py` | Where is the exit — region / ISP / ASN? / 出口在哪 —— 地区 / 运营商 / ASN？ |
| 4. Desensitization / 数据脱敏 | Rules in `SKILL.md` §Part 4 | How to scrub logs before they land on disk? / 日志落盘前怎么脱敏？ |

## Quick start / 快速上手

```bash
# 1. Identify the endpoint — stop here if it fails / 先认端点，不过就停
scripts/fingerprint-verify.sh HOST PORT
scripts/fingerprint-verify.sh ENDPOINTS_FILE   # one HOST:PORT per line

# 2. Verify the browser — seven-site check-up / 验浏览器 —— 七站体检
xvfb-run -a <venv-patchright>/bin/python scripts/test_detection_v36.py --group v36

# 3. Probe the exit — single shot, low frequency / 探出口 —— 单次低频
python3 scripts/purity-check.py [--log <path>]
python3 scripts/purity-check.py --selftest   # offline self-test / 离线自检

# 4. Scrub before landing on disk / 落盘前先脱敏
# dpl= keep 12-char prefix only; agent q= redacted; agent path first
# segment redacted; FingerprintJS request-ID segments redacted.
# dpl= 只留 12 位前缀；agent q= 打码；agent 路径首段打码；
# FingerprintJS 请求标识段打码。
```

Full method, exact response shapes, packet layout, settle rules, and
field record: see `SKILL.md`.

完整方法、精确响应形态、包结构、收敛规则、实战记录见 `SKILL.md`。

## Rules / 铁律

- No credentials are needed or used. Never send a credential you do
  not own.
- Never present "TCP connects" as "service is up".
- Always run a positive control first (Cloudflare/Google for
  fingerprint tools; a known-good node for the detection suite).
- Compare fingerprints across T1 and T2, ≥30 minutes apart.
- Exit probe is single-shot and low-frequency. Never batch it.
- Scrub before landing on disk.

- 不需要、也不使用任何凭据。绝不发送不属于自己的凭据。
- 绝不把“TCP 通”说成“服务在”。
- 先跑阳性对照（指纹工具对 Cloudflare/Google；检测套件对已知好节点）。
- 指纹至少比对两个间隔 ≥30 分钟的时段（T1/T2）。
- 出口探针单次低频，绝不批量刷。
- 落盘前先脱敏。

## Division of labor / 分工

- **1 号 (screening / 筛选环节)**: uses this kit to verify a
  candidate node before it goes onto the GCP qualified list. Uses it,
  does not modify it.
- **3 号 (acceptance / 接纳环节)**: after receiving the GCP qualified
  list, re-verifies each node with this kit before connecting it to
  the fleet (second confirmation). Uses it, does not modify it.
- **2 号 (tool maintenance / 工具维护)**: owns maintenance and
  modification of all scripts in this kit. After any change, syncs to
  the local run copy, to GCP, and to the 525 GitHub `node-verify-kit`
  repository.

- **1 号（筛选环节）**：节点上 GCP 合格清单之前，用本包验节点。
  只用不改。
- **3 号（接纳环节）**：收到 GCP 合格清单后、接入舰队之前，用本包
  复验每个节点（二次确认）。只用不改。
- **2 号（工具维护）**：负责本包全部脚本的维护改造。改完同步到本
  机运行版、GCP、525 GitHub 的 `node-verify-kit` 仓库。

## Update mechanism / 更新机制

- When CloakBrowser ships a new version (v37, v38, …) or the
  fingerprint kit changes, 2 号 updates this skill, then syncs the
  change to the local run copy, to GCP, and to the 525 GitHub
  `node-verify-kit` repository. Every update records its version and
  changelog in `SKILL.md` (§ Version history).
- Do not update only locally. A change that is not on GitHub is not
  shipped.
- CloakBrowser 出新版（v37、v38……）或指纹包有改动时，2 号改本
  skill，改完同步到本机运行版、GCP、525 GitHub 的 `node-verify-kit`
  仓库。每次更新在 `SKILL.md`（版本历史）记版本号和变更。
- 只改本地不算更新。没上 GitHub 的改动等于没发出去。

## Version history / 版本历史

- v1.0 (2026-12-10): first release. Merges Protocol Fingerprint Kit
  (4 tools + pipeline) with CloakBrowser browser stack (reference
  env), detection suite v36, exit probe, and desensitization rules.
- v1.0（2026-12-10）：首版。合并协议指纹包（4 件工具 + 流水线）
  与 CloakBrowser 浏览器栈（参考环境）、检测套件 v36、出口探针、
  脱敏规则。

## Repository / 仓库

GitHub (525 account): https://github.com/weijeson525-sys/node-verify-kit
