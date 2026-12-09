# -*- coding: utf-8 -*-
"""test_detection_v36.py — R39 v36 检测脚本（v14 进位，Sannysoft settle 收敛条件沿用）。

相对 v12 只改 Sannysoft 站的 settle 逻辑（R14-T3 建议 4 条，总协调员
R15 §6 决断、R16 落地 v13；R13 #3 与 R15-T3 run2 两份实测支撑）：
  1. 双稳定才 break：passed>0 或 failed>0 触发后，(passed, failed, ok,
     PHANTOM, len 桶) 连续 ≥30s 墙钟无变化才 break；变化则重置计时。
  2. failed>0 且 passed==0 稳定 ≥60s → 记独立结局 partial/stuck（不记
     fail），触发一次重载（goto 重试）后再采样；重载后仍卡住才记
     partial/stuck 收尾。
  3. len 下限：settle 超时仍 len<500（错误页/空白）→ 记 not loaded，
     不记 pass/fail，不参与 verdict 统计。
  4. failed>0 时立即存全文快照（首现一次 + 重载后复现一次），附 failed/
     passed 行名；只存文本，不改判定。
  其余站行为一字未动；check_sannysoft 本身未改（done/verdict 口径仍为
  passed>0 或 failed>0 即 done），收敛语义只在 run_site 的 Sannysoft
  分支里实现。版本号进位：--group 含 v36 默认 v36、import
  own_chromium_v36、browser_kind v36、CA HOME 与 OUTROOT 改到
  rounds/r39-own-version-v36。

test_detection_v7.py — R10 v7 检测脚本（v6 + R10 通用长 token 前缀脱敏）。

相对 v3 改两项：
1. R7-T1：每站 request/response/requestfailed/console 监听器在 run_site
   返回后立即 page.remove_listener 摘除，且全部回调以默认参数绑定当站
   netlog/consolelog/t_net0（防旧监听器向新站列表写）。
2. R7-T4：eval_main 无条件主世界读取（isolated_context=False），废弃
   group in ("v2","v3") 条件——组名改后该条件曾致 Turnstile 误测。
其余 v3 行为不变。组名 v4；import own_chromium_v4（系统版优先，解压版回落）。输出：rounds/r7-own-version-v4/ 下每站 raw 文本 + summary.json。

相对 v2 只改四项（R6 任务书）：
  1. settle 默认 180s（--settle 可调）；FingerprintJS 单独 600s 上限，
     以 agent 请求（fingerprint.com/r4a0Rd2Xs/）或 CDN fallback
     （fpnpmcdn.net）请求完成（响应或失败）为提前结束条件，完成后
     再给 60s 宽限等 visitor ID。
  2. Turnstile 判据改用 T1 新口径：window.turnstile 可读 且（CDP pierce
     iframe ≥1 或 cf-turnstile-response input 有值）；废弃
     querySelectorAll('iframe')>0。pierce 用 CDP DOM.getDocument
     (pierce=true)（参考 T1 r6_shadow_verify.py）。
  3. CA 导入对照开关 --ca-import on/off；on 时 own_chromium_v3 用隔离
     HOME + certutil 导入 CA，ignore_https_errors=False；off 时维持 v2 行为。
  4. 其余 v2 架构不变（Patchright 1.64.4 + 真 Chrome 158 解压版，
     venv r5-direct/venv-patchright/，Xvfb headed，LocalAuthProxy）。

用法：
  xvfb-run -a <r5-direct>/venv-patchright/bin/python test_detection_v3.py --group v3 [--ca-import off|on] [--settle 180] [--sites ...]

输出：rounds/r6-own-version-v3/v3/ 下每站 raw 文本 + summary.json；
comparison.md 由 v3 summary.json + R5 基线汇总后另写。
"""
import argparse
import base64
import datetime
import json
import os
import re
import socket
import sys
import threading
import time
import traceback
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
WORKDIR = HERE
R5DIR = os.path.join(WORKDIR, "r5-direct")
OUTROOT = os.path.join(WORKDIR, "rounds", "r39-own-version-v36")
FPJS_SETTLE_CAP = 600  # FingerprintJS 单独上限（R6 任务书）
FPJS_AGENT_GRACE = 60  # agent/fallback 请求完成后等 visitor ID 的宽限
CHROMIUM_EXE = "/home/hatch/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome"
sys.path.insert(0, HERE)

GOTO_TIMEOUT = 180000


class LocalAuthProxy:
    """本地 CONNECT 转发器（仅 127.0.0.1），自包含复刻 R4 同名类。
    本文件须在 patchright venv 与 playwright venv 下都能跑，故不 import
    own_chromium / own_chromium_v2 的同名类。账密只从当次环境变量读取。"""

    def __init__(self):
        u = urlparse(os.environ["HTTPS_PROXY"])
        self._upstream = (u.hostname, u.port)
        self._auth = "Basic " + base64.b64encode(
            f"{u.username}:{u.password}".encode()).decode()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(50)
        self.port = self._srv.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def server(self):
        return f"http://127.0.0.1:{self.port}"

    def _serve(self):
        while True:
            try:
                c, _ = self._srv.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    @staticmethod
    def _relay(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def _handle(self, client):
        try:
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = client.recv(4096)
                if not chunk:
                    return
                req += chunk
            line = req.split(b"\r\n", 1)[0].decode("latin1")
            parts = line.split(" ")
            if len(parts) < 2 or parts[0] != "CONNECT":
                client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                return
            hostport = parts[1]
            up = socket.create_connection(self._upstream, timeout=90)
            up.sendall(
                f"CONNECT {hostport} HTTP/1.1\r\nHost: {hostport}\r\n"
                f"Proxy-Authorization: {self._auth}\r\n"
                "Proxy-Connection: Keep-Alive\r\n\r\n".encode())
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = up.recv(4096)
                if not chunk:
                    return
                resp += chunk
            client.sendall(resp)
            if b"200" not in resp.split(b"\r\n", 1)[0]:
                return
            t1 = threading.Thread(target=self._relay, args=(client, up), daemon=True)
            t2 = threading.Thread(target=self._relay, args=(up, client), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    def stop(self):
        try:
            self._srv.close()
        except OSError:
            pass


def now():
    return datetime.datetime.now(
        datetime.timezone(datetime.timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S CST")


def clean(text, limit=6000):
    return re.sub(r"\s+", " ", text or "").strip()[:limit]


def eval_main(page, js, group):
    """主世界 evaluate：Patchright 默认隔离上下文，须显式 isolated_context=False；
    原版 Playwright 无此参数。"""
    # R7-T4 修正：无条件主世界读取。原条件 group in ("v2","v3") 在组名改成
    # "v4-system" 后悄悄落入隔离上下文，导致 Turnstile 的 window.turnstile
    # 恒为 undefined、pierce 门控恒跳过——T4 retry2/3/4 的 Turnstile 未通过
    # 均是该测量 bug 的产物，verdict 作废（见 r7-t4-systemchrome.md §4）。
    # 本脚本只跑 Patchright（原版 Playwright 无此参数的问题不存在）。
    return page.evaluate(js, isolated_context=False)


def sanitize_log_text(s):
    """脱敏：agent URL 中的公开标识段（20 位）只留结构，不落完整值。

    匹配 fingerprint.com/r4a0Rd2Xs/web/v4/<段> 与 fpnpmcdn.net/v4/<段>，
    段替换为 <public-key-redacted>；visitor ID 只允许前缀形式出现，
    调用方在写 raw 前先用已知的 vid 做整体替换（见 run_site）。
    """
    if not s:
        return s
    s = re.sub(r"(r4a0Rd2Xs/web/v4/)[A-Za-z0-9]{20,}",
               r"\1<public-key-redacted>", s)
    s = re.sub(r"(fpnpmcdn\.net/v4/)[A-Za-z0-9]{20,}",
               r"\1<public-key-redacted>", s)
    # 识别请求标识段：同源 event 路径与 api.fpjs.io 路径段、q= 请求 ID
    #（均为按次随机标识，结构上与 key/claim 无异，一律只留结构）。
    s = re.sub(r"(r4a0Rd2Xs/)(?!web/)[A-Za-z0-9/_-]+",
               r"\1<path-redacted>", s)
    s = re.sub(r"(api\.fpjs\.io/)[A-Za-z0-9/_-]+",
               r"\1<path-redacted>", s)
    s = re.sub(r"([?&]q=)[A-Za-z0-9]{16,}", r"\1<redacted>", s)
    # R10 通用兜底：任何残留的 ≥20 位连续字母数字 token（visitor ID /
    # FP ID / hash / token 全值）一律只留 12 位前缀。须在 verdict 判定之后、
    # 落盘之前调用（本函数只用于落盘文本，不参与判定）。
    s = re.sub(r"(?<![A-Za-z0-9])([A-Za-z0-9]{12})[A-Za-z0-9]{8,}(?![A-Za-z0-9])",
               r"\1…<redacted>", s)
    return s


def body_text(page, group):
    try:
        return eval_main(page, "() => document.body ? document.body.innerText : ''", group)
    except Exception:  # noqa: BLE001
        return ""


# ---------------------------------------------------------------------------
# 各站完成条件与 verdict（返回 done, verdict, detail）
# ---------------------------------------------------------------------------
def check_rebrowser(page, group, text):
    # 注意：本页正文包含操作说明全文，其中提到 'detections-json' 等词，
    # 不能用正文包含该词判 done；只认灯号计数或 #detections-json 元素的
    # 实际内容（evaluate 直读）。
    red = text.count("🔴")
    grn = text.count("🟢")
    yel = text.count("🟡")
    red_items = []
    json_len = 0
    try:
        js = eval_main(page, """() => {
          try { window.dummyFn && window.dummyFn(); } catch(e){}
          try { document.getElementsByClassName('div'); } catch(e){}
          const el = document.getElementById('detections-json');
          return el ? el.textContent.slice(0, 6000) : ''; }""", group)
        json_len = len(js or "")
        if js:
            try:
                data = json.loads(js)
                items = data if isinstance(data, list) else data.get("detections", data)
                if isinstance(items, list):
                    for it in items:
                        name = it.get("name") or it.get("id") or "? "
                        status = str(it.get("status") or it.get("result") or "")
                        if "fail" in status.lower() or "red" in status.lower():
                            red_items.append(f"{name}:{status}")
            except Exception:  # noqa: BLE001
                pass
    except Exception:  # noqa: BLE001
        pass
    done = (red + grn + yel) >= 5 or json_len > 50
    verdict = "通过" if red == 0 and grn >= 10 else ("未通过" if red > 0 else "未出数")
    return bool(done), verdict, f"🔴{red} 🟡{yel} 🟢{grn} detections-json_len={json_len} 红项:{red_items or '无（按灯计数）'}"


def check_creepjs(page, group, text):
    # CreepJS 内文实测格式（2026-12-08 v2 raw）：
    #   Headless… / chromium: true / 44% like headless: <hash>
    #   0% headless: <hash> / 0% stealth: <hash>
    # 百分比在标签前，不在冒号后；worker 五项各为一行 "blocked"。
    m_chr = re.search(r"chromium:\s*(true|false)", text, re.I)
    m_like = re.search(r"(\d+)%\s*like headless", text, re.I)
    m_head = re.search(r"(\d+)%\s*headless", text, re.I)
    m_stealth = re.search(r"(\d+)%\s*stealth", text, re.I)
    worker_blocked = bool(re.search(r"Worker[\s\S]{0,400}?blocked", text))
    fp_done = "FP ID:" in text and "Computing..." not in text
    like = int(m_like.group(1)) if m_like else None
    head = int(m_head.group(1)) if m_head else None
    stealth = int(m_stealth.group(1)) if m_stealth else None
    detail = (f"chromium={m_chr.group(1) if m_chr else '?'} like-headless={like}% "
              f"headless={head}% stealth={stealth}% "
              f"FP-done={fp_done} worker-blocked={worker_blocked}")
    done = fp_done and stealth is not None
    if head == 0 and not worker_blocked and stealth not in (None, 0):
        verdict = "通过"
    elif head == 0:
        verdict = "部分通过"
    else:
        verdict = "未通过"
    return bool(done), verdict, detail


def check_sannysoft(page, group, text):
    failed = len(re.findall(r"failed", text, re.I))
    passed = len(re.findall(r"passed", text, re.I))
    ok = len(re.findall(r"\bok\b", text, re.I))
    done = passed > 0 or failed > 0
    verdict = "通过" if done and failed == 0 else ("未通过" if failed > 0 else "未出数")
    webgl_missing = "Canvas has no webgl context" in text
    return bool(done), verdict, f"passed={passed} failed={failed} ok={ok} webgl无上下文={webgl_missing}"


def check_fingerprint(page, group, text):
    vid = None
    conf = None
    m = re.search(r"[Vv]isitor ID[:\s]*([A-Za-z0-9]{20,})", text)
    if not m:
        m = re.search(r'"visitor_id":\s*"([A-Za-z0-9]{20,})"', text)
    if not m:
        m = re.search(r"YOUR REAL BROWSER.S VISITOR ID\s+([A-Za-z0-9]{20,})", text)
    if m:
        vid = m.group(1)
    m2 = re.search(r"[Cc]onfidence[^0-9]*([0-9]+(?:\.[0-9]+)?)", text)
    if m2:
        conf = m2.group(1)
    # 备选：直接在 DOM 里找含 visitor 的节点文本
    if not vid:
        try:
            dom = eval_main(page, """() => {
              const els = Array.from(document.querySelectorAll('*'))
                .filter(e => e.children.length === 0 && /visitor/i.test(e.textContent || ''));
              return els.slice(0, 5).map(e => e.textContent.trim()).join(' || ').slice(0, 1000);
            }""", group)
            if dom:
                m3 = re.search(r"([A-Za-z0-9]{20,})", dom)
                if m3:
                    vid = m3.group(1)
        except Exception:  # noqa: BLE001
            pass
    done = vid is not None
    verdict = "通过" if vid else "未出数"
    return bool(done), verdict, f"visitorID={'已出(' + vid[:12] + '…)' if vid else '未出'} confidence={conf} body_len={len(text)}"


def pierce_iframe_count(context, page):
    """CDP DOM.getDocument(pierce=true) 数 iframe（含 closed shadow root 内）。

    复刻 T1 r6_shadow_verify.py 的 walk。返回 iframe 属性 dict 列表。
    """
    cdp = context.new_cdp_session(page)
    doc = cdp.send("DOM.getDocument", {"depth": -1, "pierce": True})
    found = []

    def walk(n):
        if n.get("nodeName") == "IFRAME":
            attrs = dict(zip(n.get("attributes", [])[0::2],
                             n.get("attributes", [])[1::2]))
            found.append({"src": attrs.get("src", ""),
                          "id": attrs.get("id", ""),
                          "title": attrs.get("title", "")})
        for c in n.get("children", []) or []:
            walk(c)
        for c in n.get("contentDocument", {}).get("children", []) or []:
            walk(c)
        if n.get("shadowRoots"):
            for sr in n["shadowRoots"]:
                walk(sr)

    walk(doc["root"])
    return found


def check_turnstile(page, group, text, netlog, context=None, pierce_cache=None):
    """T1 新口径（R6 v3）：window.turnstile 可读 且（CDP pierce iframe ≥1
    或 cf-turnstile-response input 有值）。废弃 querySelectorAll('iframe')>0
    （T1 已证：iframe 在 closed shadow root 里，旧判据恒为 0）。
    pierce_cache 为调用方传入的 dict，用于跨轮询缓存已找到的 iframe 数
    （CDP 全树遍历较重，找到后不再重复查）。
    """
    if pierce_cache is None:
        pierce_cache = {}
    try:
        st = eval_main(page, """() => ({
          turnstileType: typeof window.turnstile,
          turnstileKeys: (typeof window.turnstile === 'object' && window.turnstile)
            ? Object.keys(window.turnstile).join(',') : '',
          domIframes: document.querySelectorAll('iframe').length,
          token: (document.querySelector('input[name="cf-turnstile-response"]') || {}).value || '',
          tokenAny: Array.from(document.querySelectorAll('input[id$="_response"]'))
            .map(i => i.value).filter(Boolean).join(',').slice(0, 80),
          hasDiv: !!document.querySelector('.cf-turnstile'),
        })""", group)
    except Exception as e:  # noqa: BLE001
        return False, "未通过（widget未渲染）", f"状态读取异常: {e!r}"
    readable = st.get("turnstileType") == "object"
    token = st.get("token") or st.get("tokenAny") or ""
    pierce_n = pierce_cache.get("pierce_n", 0)
    pierce_srcs = pierce_cache.get("pierce_srcs", [])
    if readable and not token and pierce_n == 0 and context is not None:
        try:
            found = pierce_iframe_count(context, page)
            pierce_n = len(found)
            pierce_srcs = [f.get("src", "")[:120] for f in found]
            pierce_cache["pierce_n"] = pierce_n
            pierce_cache["pierce_srcs"] = pierce_srcs
        except Exception as e:  # noqa: BLE001
            pierce_srcs = [f"cdp-error:{e!r}"]
    ok = readable and (pierce_n >= 1 or bool(token))
    api = [e for e in netlog if "challenges.cloudflare.com" in e["url"]]
    api_s = "; ".join(f"{e['url'].split('/')[-1][:40]}->{e.get('status', e.get('kind', '?'))}" for e in api) or "无challenges.cloudflare.com请求"
    done = ok
    verdict = "通过" if ok else "未通过（widget未完全渲染）"
    detail = (f"turnstile={st.get('turnstileType')}({(st.get('turnstileKeys') or '')[:80]}) "
              f"pierce_iframes={pierce_n} {pierce_srcs} token={'已签发' if token else '无'} "
              f"domIframes(旧口径,仅参考)={st.get('domIframes')} cf-div={st.get('hasDiv')} api.js链={api_s}")
    return bool(done), verdict, detail


def check_browserscan(page, group, text):
    m = re.search(r"[Aa]uthenticity[:\s]*([0-9]+)%", text)
    score = m.group(1) if m else None
    done = score is not None
    verdict = "通过" if score == "100" else ("部分通过" if score else "未出数")
    return bool(done), verdict, f"authenticity={score}% body_len={len(text)}"


SITES = [
    ("rebrowser-bot-detector", "https://rebrowser-bot-detector.pages.dev/", check_rebrowser),
    ("CreepJS", "https://abrahamjuliot.github.io/creepjs/", check_creepjs),
    ("Sannysoft", "https://bot.sannysoft.com/", check_sannysoft),
    ("FingerprintJS demo", "https://fingerprint.com/demo/", check_fingerprint),
    ("Turnstile demo", "https://demo.turnstile.workers.dev/", check_turnstile),
    ("BrowserScan", "https://browserscan.net/", check_browserscan),
]


def run_site(page, group, name, url, check, settle_s, outdir, netlog, human_fn=None, context=None):
    # FingerprintJS 单独 600s 上限（R6 任务书）；其余站用 --settle（默认 180s）。
    if name == "FingerprintJS demo":
        settle_s = FPJS_SETTLE_CAP
    pierce_cache = {}
    fpjs_agent_terminal = []  # agent/fallback 请求的终端事件（响应或失败）
    fpjs_agent_done_waited = None
    t0 = time.time()
    status, commit_s, title, err = None, None, "", ""
    last_exc = None
    for attempt in (1, 2):  # goto 120s 上限内失败可重试 1 次（出口抖动常见）
        try:
            t_goto = time.time()
            resp = page.goto(url, timeout=GOTO_TIMEOUT, wait_until="commit")
            commit_s = round(time.time() - t_goto, 1)
            status = resp.status if resp else None
            title = page.title()
            last_exc = None
            break
        except Exception as e:  # noqa: BLE001
            last_exc = e
            print(f"  [{name}] goto 尝试 {attempt} 失败: {type(e).__name__}: {clean(str(e), 200)}", flush=True)
            time.sleep(3)
    if last_exc is not None:
        return {"site": name, "url": url, "verdict": "未加载",
                "detail": f"goto两次均失败（每次180s上限）: {type(last_exc).__name__}: {clean(str(last_exc), 300)}",
                "http": None, "commit_s": None, "settle_s": round(time.time() - t0, 1)}
    if human_fn:
        try:
            human_fn(page)
        except Exception as e:  # noqa: BLE001
            print(f"  [human] 行为执行异常: {e!r}", flush=True)
    verdict, detail = "未出数", ""
    done = False
    waited = 0.0
    text = ""
    vid_found = None
    # --- R26 v23 Sannysoft settle 状态（仅 Sannysoft 站；R14-T3 建议 4 条）---
    sanny = (name == "Sannysoft")
    sanny_sig = None          # (passed, failed, ok, phantom, len//100) 五元组
    sanny_sig_since = None    # 当前五元组首次出现的墙钟（time.time()）
    sanny_failed_snaps = 0    # 已存 failed 全文快照数
    sanny_snapshot_path = None
    sanny_reloaded = False    # 是否已触发过一次重载（只触发一次）
    sanny_stuck = False       # 是否以 partial/stuck 收尾
    sanny_reload = None       # 重载记录（goto 成败/耗时）
    sanny_reload_trigger_stable_s = None  # R26 v23：触发重载时五元组稳定秒数
    sanny_reload_second_window_stable_s = None  # R26 v23：重载后第二窗口稳定秒数（partial/stuck 收尾时）
    while waited <= settle_s:
        text = body_text(page, group)
        try:
            if name == "Turnstile demo":
                done, verdict, detail = check(page, group, text, netlog, context, pierce_cache)
            else:
                done, verdict, detail = check(page, group, text)
        except Exception as e:  # noqa: BLE001
            detail = f"检查异常: {e!r}"
        if name == "FingerprintJS demo":
            # 提前结束条件：agent 请求（fingerprint.com/r4a0Rd2Xs/）或 CDN
            # fallback（fpnpmcdn.net）请求完成（响应或失败）；完成后给 60s
            # 宽限等 visitor ID，宽限耗尽即结束（不再跑满 600s）。
            if fpjs_agent_done_waited is None:
                for e in netlog:
                    if e["kind"] in ("response", "requestfailed") and (
                            "r4a0Rd2Xs" in e["url"] or "fpnpmcdn.net" in e["url"]):
                        fpjs_agent_terminal.append(
                            {"kind": e["kind"], "url": sanitize_log_text(e["url"]),
                             "status": e.get("status"), "t": e.get("t")})
                        fpjs_agent_done_waited = waited
                        break
            if done:
                break
            if fpjs_agent_done_waited is not None and \
                    waited - fpjs_agent_done_waited >= FPJS_AGENT_GRACE:
                detail += f" | agent/fallback请求已完成({fpjs_agent_terminal})，60s宽限内visitor ID未出"
                break
        elif sanny:
            # R26 v23 Sannysoft 收敛（R14-T3 建议 4 条；其余站不走此分支）。
            # 五元组签名：计数 + len 桶；用墙钟计时（卡顿时 evaluate 本身可
            # 拖到 ~31s，poll 次数不可信，见 R14-T3 §2.4）。
            s_passed = len(re.findall(r"passed", text, re.I))
            s_failed = len(re.findall(r"failed", text, re.I))
            s_ok = len(re.findall(r"\bok\b", text, re.I))
            s_phantom = len(re.findall(r"PHANTOM", text))
            cur_sig = (s_passed, s_failed, s_ok, s_phantom, len(text) // 100)
            now_w = time.time()
            if cur_sig != sanny_sig:
                sanny_sig = cur_sig
                sanny_sig_since = now_w
            stable_s = now_w - sanny_sig_since
            # 建议 4：failed>0 即存全文快照（首现一次；重载后复现再存一次），
            # 附 failed/passed 行名；只存文本，不改判定。
            if s_failed > 0 and (sanny_failed_snaps == 0 or
                                 (sanny_reloaded and sanny_failed_snaps == 1)):
                sanny_failed_snaps += 1
                snap_path = os.path.join(
                    outdir, f"Sannysoft_failed_{sanny_failed_snaps}_{int(waited)}s.txt")
                try:
                    failed_lines = [ln.strip() for ln in text.splitlines()
                                    if re.search(r"failed", ln, re.I)]
                    passed_lines = [ln.strip() for ln in text.splitlines()
                                    if re.search(r"passed", ln, re.I)]
                    with open(snap_path, "w", encoding="utf-8") as sf:
                        sf.write(f"site: Sannysoft\nwaited_s: {int(waited)}\n"
                                 f"stable_s: {round(stable_s, 1)}\n"
                                 f"passed={s_passed} failed={s_failed} ok={s_ok} "
                                 f"phantom={s_phantom} len={len(text)}\n"
                                 f"failed_lines: {failed_lines}\n"
                                 f"passed_lines: {passed_lines}\n"
                                 f"--- body innerText 原文（已脱敏） ---\n"
                                 f"{sanitize_log_text(text)}\n")
                    sanny_snapshot_path = snap_path
                    detail += (f" | failed快照已存({os.path.basename(snap_path)}) "
                               f"failed行:{failed_lines or '无'}")
                except Exception as e:  # noqa: BLE001
                    detail += f" | failed快照保存失败: {e!r}"
            if done:
                if s_failed > 0 and s_passed == 0:
                    # 建议 2：failed>0 且 passed==0 稳定 ≥60s → partial/stuck，
                    # 不记 fail；先触发一次重载再采样，重载后仍卡住才收尾。
                    if stable_s >= 60:
                        if not sanny_reloaded:
                            sanny_reloaded = True
                            sanny_reload_trigger_stable_s = round(stable_s, 1)
                            t_r = time.time()
                            try:
                                r_resp = page.goto(url, timeout=GOTO_TIMEOUT,
                                                   wait_until="commit")
                                sanny_reload = {"ok": True,
                                                "http": r_resp.status if r_resp else None,
                                                "dur_s": round(time.time() - t_r, 1)}
                            except Exception as e:  # noqa: BLE001
                                sanny_reload = {"ok": False,
                                                "err": f"{type(e).__name__}: {clean(str(e), 200)}",
                                                "dur_s": round(time.time() - t_r, 1)}
                            detail += (f" | failed>0/passed==0 稳定{round(stable_s, 1)}s≥60s"
                                       f"触发一次重载: {sanny_reload}")
                            print(f"  [Sannysoft] partial/stuck 嫌疑态稳定≥60s，"
                                  f"触发一次重载（触发时 stable_s="
                                  f"{sanny_reload_trigger_stable_s}s）: {sanny_reload}",
                                  flush=True)
                            sanny_sig = None
                            sanny_sig_since = None
                            # 不 break：重载后继续轮询，下一轮重读正文。
                        else:
                            verdict = "partial/stuck"
                            sanny_reload_second_window_stable_s = round(stable_s, 1)
                            detail += (f" | 重载后仍 failed>0/passed==0 稳定"
                                       f"{round(stable_s, 1)}s≥60s，记 partial/stuck，不记 fail")
                            sanny_stuck = True
                            break
                    # 稳定 <60s：继续等，不 break、不判未通过。
                else:
                    # 建议 1：双稳定 ≥30s 墙钟才 break；变化已重置计时。
                    if stable_s >= 30:
                        detail += f" | 五元组双稳定{round(stable_s, 1)}s≥30s后break"
                        break
                    # 稳定 <30s：继续等，不提前截断。
        elif done:
            break
        time.sleep(5)
        waited += 5
    # R26 v23 建议 3：settle 超时仍 len<500（错误页/空白）→ 记 not loaded，
    # 不记 pass/fail；仅当循环因超时退出、且未以 partial/stuck 收尾时适用。
    if sanny and not sanny_stuck and waited > settle_s and len(text) < 500:
        verdict = "未加载"
        detail += f" | settle超时仍 len={len(text)}<500，记 not loaded"
    elif sanny and not sanny_stuck and waited > settle_s:
        # 超时退出且未收敛：任何 failed>0 的未收敛态都不判未通过（中间态
        # 未排除，R15 中间态恰为 failed=3/passed=0）；快照在首现轮已存。
        s_passed = len(re.findall(r"passed", text, re.I))
        s_failed = len(re.findall(r"failed", text, re.I))
        if s_failed > 0:
            verdict = "未出数"
            detail += (" | settle超时：failed>0 未达收敛阈值，"
                       "未定性为失败（快照已存）")
        elif done:
            detail += " | settle超时未达30s双稳定，按末次采样 verdict 计"
    if sanny and (sanny_reloaded or sanny_failed_snaps):
        # 收敛过程注记：轮询中 detail 每轮被 check 重写，收尾时补记一次。
        if sanny_reloaded and "触发一次重载" not in detail:
            detail += (f" | 重载1次: {sanny_reload}"
                       f"（触发时 stable_s={sanny_reload_trigger_stable_s}s）")
        if sanny_failed_snaps and "failed快照" not in detail:
            detail += (f" | failed快照×{sanny_failed_snaps}"
                       f"({os.path.basename(sanny_snapshot_path) if sanny_snapshot_path else '?'})")
    # 脱敏后落盘：body 原文可能含完整 visitor ID / agent URL 标识段。
    raw_text = sanitize_log_text(text)
    try:
        m_vid = re.search(r"[Vv]isitor ID[:\s]*([A-Za-z0-9]{20,})", text)
        if m_vid:
            vid_found = m_vid.group(1)
            raw_text = raw_text.replace(vid_found, vid_found[:12] + "…<redacted>")
        else:
            # 兜底：detail 里只露了 vid 前 12 位前缀，用前缀把 body 内同前缀的
            # 完整 token 一并隐去（visitor ID 以其他文案形式出现时）。
            m_pre = re.search(r"已出\(([A-Za-z0-9]{12})…\)", detail)
            if m_pre:
                raw_text = re.sub(re.escape(m_pre.group(1)) + r"[A-Za-z0-9]{8,}",
                                  m_pre.group(1) + "…<redacted>", raw_text)
    except Exception:  # noqa: BLE001
        pass
    raw_path = os.path.join(outdir, re.sub(r"[^A-Za-z0-9]+", "_", name) + ".txt")
    with open(raw_path, "w", encoding="utf-8") as f:
        f.write(f"site: {name}\nurl: {url}\nhttp: {status}\ncommit_s: {commit_s}\n"
                f"settle_waited_s: {waited}\ntitle: {title}\nverdict: {verdict}\ndetail: {sanitize_log_text(detail)}\n"
                f"--- body innerText 原文（已脱敏） ---\n{raw_text}\n")
    res = {"site": name, "url": url, "verdict": verdict, "detail": sanitize_log_text(detail),
           "http": status, "commit_s": commit_s, "settle_s": waited,
           "title": title, "raw": raw_path}
    if name == "FingerprintJS demo":
        res["fpjs_agent_terminal"] = fpjs_agent_terminal
    if sanny:
        # R26 v23：Sannysoft 收敛过程留痕（供复核新判据是否命中）。
        res["sannysoft_settle_v36"] = {
            "reloaded": sanny_reloaded, "reload": sanny_reload,
            "reload_trigger_stable_s": sanny_reload_trigger_stable_s,
            "reload_second_window_stable_s": sanny_reload_second_window_stable_s,
            "stuck": sanny_stuck, "failed_snapshots": sanny_failed_snaps,
            "snapshot": sanny_snapshot_path,
            "final_len": len(text),
            "final_sig": list(sanny_sig) if sanny_sig else None,
        }
    return res


def warmup_nav(page, url):
    """R14 预热臂：同一 context / 同一 page 先做一次轻量预热导航（只 goto
    到 commit，不 settle、不挂监听器），再由 run_site 做正式出数。
    目的：复用已建立的 CONNECT 隧道，绕开 Chromium HttpProxyConnectJob
    的 30s 隧道定时器（R13-T1 定位）。预热在监听器挂载前执行，预热期
    流量不进正式跑的 netlog，不污染 FPJS agent 提前结束判据与计量口径。
    预热跳本身仍赌 30s 窗口：死于 30s 即记失败，正式跑照常进行（新导航
    = 新 ConnectJob = 新 30s 窗口），如实记分。"""
    last_exc = None
    commit_s, status = None, None
    for attempt in (1, 2):
        try:
            t_g = time.time()
            resp = page.goto(url, timeout=GOTO_TIMEOUT, wait_until="commit")
            commit_s = round(time.time() - t_g, 1)
            status = resp.status if resp else None
            last_exc = None
            break
        except Exception as e:  # noqa: BLE001
            last_exc = e
            print(f"  [预热] goto 尝试 {attempt} 失败: {type(e).__name__}: {clean(str(e), 200)}", flush=True)
            time.sleep(3)
    if last_exc is not None:
        return {"warmup": "失败", "warmup_commit_s": None, "warmup_http": None,
                "warmup_detail": f"预热导航 goto 两次均失败: {type(last_exc).__name__}: {clean(str(last_exc), 200)}"}
    return {"warmup": "成功", "warmup_commit_s": commit_s, "warmup_http": status,
            "warmup_detail": f"预热导航 commit {commit_s}s http {status}"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--group", choices=["v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", "v36"], default="v36")
    ap.add_argument("--human", choices=["off", "on"], default="off")
    ap.add_argument("--settle", type=int, default=180)
    ap.add_argument("--ca-import", choices=["off", "on"], default="off")
    ap.add_argument("--dark", choices=["off", "on"], default="on")
    ap.add_argument("--warmup", choices=["off", "on"], default="off")
    ap.add_argument("--sites", default="")
    ap.add_argument("--tag-suffix", default="")
    args = ap.parse_args()
    group, human = args.group, args.human
    ca_import = args.ca_import == "on"
    tag = group + ("-human" if human == "on" else "") + args.tag_suffix
    outdir = os.path.join(OUTROOT, tag)
    os.makedirs(outdir, exist_ok=True)
    selected = [s for s in SITES if not args.sites or s[0] in args.sites.split(",")]
    print(f"组别: {tag}  settle={args.settle}s（FingerprintJS单独上限{FPJS_SETTLE_CAP}s）"
          f"  ca-import={args.ca_import}  站点={len(selected)}  开始 {now()}", flush=True)

    from patchright.sync_api import sync_playwright
    import own_chromium_v36 as v3
    pw_ctx = sync_playwright()
    pw = pw_ctx.__enter__()
    context, proxy, kind = v3.launch_context(pw, ca_import=ca_import)
    browser_kind = f"v36/{kind}"
    human_fn = (lambda pg: v3.human_behave(pg)) if human == "on" else None
    close = lambda: (context.close(), proxy.stop(), pw_ctx.__exit__(None, None, None))  # noqa: E731

    results = {"group": tag, "browser": browser_kind, "human": human,
               "ca_import": args.ca_import, "dark": args.dark, "warmup": args.warmup, "started": now(),
               "settle_s": args.settle, "fpjs_settle_cap_s": FPJS_SETTLE_CAP,
               "sites": []}
    try:
        page = context.new_page()
        if args.dark == "on":
            v3.apply_dark_mode(page)
        # [0] 本地自测（主世界读取）
        try:
            r = v3.selftest_dict(page)
            passed, failed = v3.consistency_check(r)
            ok = r["webdriver"] is False and r["hasChrome"] and r["plugins"] > 0 and not failed
            results["sites"].append({
                "site": "本地自测", "url": "about:blank",
                "verdict": "通过" if ok else "未通过",
                "detail": f"{r} 一致性通过={passed} 失败={failed}",
                "http": None, "commit_s": None, "settle_s": 0})
            print(f"[0] 本地自测 -> {results['sites'][-1]['verdict']}: {results['sites'][-1]['detail'][:400]}", flush=True)
        except Exception:  # noqa: BLE001
            results["sites"].append({"site": "本地自测", "url": "about:blank",
                                     "verdict": "未通过", "detail": traceback.format_exc(limit=3),
                                     "http": None, "commit_s": None, "settle_s": 0})
        # [1-6] 检测站（Turnstile / FingerprintJS / CreepJS 挂网络+控制台监听，
        # 用于 P0 根因：api.js 加载链、worker 脚本失败、FPJS agent 请求是否完成）
        for name, url, check in selected:
            print(f"[{name}] {url}", flush=True)
            netlog, consolelog = [], []
            # R14 预热臂（独立对照，不改基线口径）：仅 FingerprintJS 站、
            # 仅 --warmup on 时，在监听器挂载前做一次轻量预热导航。
            warmup_info = None
            if args.warmup == "on" and name == "FingerprintJS demo":
                warmup_info = warmup_nav(page, url)
                print(f"  [预热] {warmup_info['warmup']} | {warmup_info['warmup_detail']}", flush=True)
            watch_domains = {
                "Turnstile demo": ["cloudflare", "turnstile"],
                "FingerprintJS demo": ["fingerprint.com", "fpjs.io", "api.fpjs",
                                       "fpnpmcdn.net", "r4a0Rd2Xs"],
                "CreepJS": ["creepjs", "github.io"],
            }.get(name, [])
            if watch_domains:
                t_net0 = time.time()

                def _keep(u, _d=tuple(watch_domains)):
                    # 必须用默认参数绑定当站域名：否则闭包共享同一变量，
                    # 前面站点的监听器会跟着匹配本站域名，造成 netlog ×N 重复
                    #（v2-retry1 的 Turnstile ×3、FingerprintJS ×2 即由此来）。
                    return any(d in u for d in _d)

                # R7-T1 修监听器跨站残留（v3 故障实证见 t1-report.md §3）：
                # v3 只给 _keep/_fail 绑了默认参数，request/response/console
                # 三个 lambda 仍以自由变量引用 netlog/consolelog/t_net0：
                # 下一站重绑变量后，旧监听器继续向新站列表写（跨站串站），
                # _fail 因 _t0 绑定旧站时间还造出 179s 错位的“第二波”失败。
                # v4 双保险：① 全部回调默认参数绑定当站列表/时钟；② 每站跑完
                # 立即 page.remove_listener 摘除（handler 引用存表）。
                def _fail(req, _t0=t_net0, _nl=netlog):
                    if not _keep(req.url):
                        return
                    try:
                        failure = str(req.failure)
                    except Exception as e:  # noqa: BLE001
                        failure = f"failure-read-error:{e!r}"
                    _nl.append({"kind": "requestfailed", "url": sanitize_log_text(req.url),
                                "failure": failure, "t": round(time.time() - _t0, 1)})

                def _on_request(req, _t0=t_net0, _nl=netlog):
                    if _keep(req.url):
                        _nl.append({"kind": "request", "url": sanitize_log_text(req.url),
                                    "t": round(time.time() - _t0, 1)})

                def _on_response(res, _t0=t_net0, _nl=netlog):
                    if _keep(res.url):
                        _nl.append({"kind": "response", "url": sanitize_log_text(res.url),
                                    "status": res.status, "t": round(time.time() - _t0, 1)})

                def _on_console(msg, _cl=consolelog):
                    _cl.append(f"{msg.type}: {msg.text[:300]}")

                page.on("request", _on_request)
                page.on("response", _on_response)
                page.on("requestfailed", _fail)
                page.on("console", _on_console)
                _site_handlers = [("request", _on_request), ("response", _on_response),
                                  ("requestfailed", _fail), ("console", _on_console)]
            else:
                _site_handlers = []
            res = run_site(page, group, name, url, check, args.settle, outdir,
                           netlog, human_fn, context)
            if warmup_info is not None:
                res["warmup"] = warmup_info
            # 摘除本站监听器：不留给下一站。
            for _ev, _h in _site_handlers:
                try:
                    page.remove_listener(_ev, _h)
                except Exception as e:  # noqa: BLE001
                    print(f"  [监听器摘除] {_ev} 失败: {e!r}", flush=True)
            res["netlog"] = netlog
            res["console"] = consolelog[:20]
            results["sites"].append(res)
            print(f"  -> {res['verdict']} | {res['detail'][:300]}", flush=True)
            with open(os.path.join(outdir, "summary.json"), "w", encoding="utf-8") as f:
                json.dump(results, f, ensure_ascii=False, indent=2)
    finally:
        try:
            close()
        except Exception:  # noqa: BLE001
            pass
    results["finished"] = now()
    with open(os.path.join(outdir, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    print(f"\n组 {tag} 完成：")
    for s in results["sites"]:
        print(f"  {s['site']}: {s['verdict']} | {s.get('detail', '')[:200]}")
    print(f"已写入 {outdir}/summary.json 及各站 raw 文本")


if __name__ == "__main__":
    main()
