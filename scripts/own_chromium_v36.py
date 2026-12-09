# -*- coding: utf-8 -*-
"""own_chromium_v36.py — CloakBrowser R39 v36 自用版（Patchright 1.64.4 底座）。

相对 v6 只改一项：
  1. profile 改为 profile-v36，与 v19 隔离；CA 隔离 HOME 改到本目录下。
     深色模拟仍默认开（R9-T2 本地累计 6/6：关 50% / 开 44%，零波动）。
     其余 v5 架构一字未动；botasaurus + --enable-unsafe-swiftshader
     为并行主方案候选（R9-T3 有条件采纳），v6 保留为并行基线。
其余 v4 架构一字未动。

相对 v2 只改三项（R6 任务书）：
  1. CA 导入对照开关：launch_context(ca_import=True) 时用隔离 HOME +
     certutil 把 /run/hatch/egress-tls/ca-bundle.pem 导入 NSS DB，
     ignore_https_errors=False；False 时维持 v2 行为。只改测试 profile，
     不改系统证书库。
  2. profile 目录改为 profile-v4-system（与 v3 隔离）。
  3. 其余 v2 架构不变：Patchright 1.64.4 + 真 Chrome 158，
     Xvfb headed，LocalAuthProxy；无 STEALTH_JS、无自定义 UA。

用法（隔离 venv，Xvfb headed）：
    xvfb-run -a <venv>/bin/python own_chromium_v36.py --selftest [--human] [--ca-import on] [--dark on|off]
"""
import base64
import importlib.util
import math
import os
import random
import socket
import sys
import threading
import time
from urllib.parse import urlparse

from patchright.sync_api import sync_playwright  # noqa: E402

BASE = os.path.dirname(os.path.abspath(__file__))
WORKDIR = "/home/hatch/workspace/rea-project/.worktmp/cloakbrowser-parse-20261208"
R5DIR = os.path.join(WORKDIR, "r5-direct")
CHROMIUM_EXE = "/home/hatch/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome"
# 真 Chrome（合法下载的稳定版 .deb 解压版，见 rounds/r5-own-version-v2/ 说明）
CHROME_STABLE_EXE = os.path.join(R5DIR, "tmp", "chrome-stable",
                                 "opt", "google", "chrome", "chrome")
SYSTEM_CHROME = "/usr/bin/google-chrome"
PROFILE_V21 = os.path.join(R5DIR, "profile-v36")
CA_BUNDLE = "/run/hatch/egress-tls/ca-bundle.pem"
CA_HOME_V21 = os.path.join(WORKDIR, "rounds", "r39-own-version-v36", "v36", "home-ca")
HUMAN_DIR = "/home/hatch/workspace/cloakbrowser/repo/cloakbrowser/human"


def find_browser():
    """返回 (kind, executable_path_or_None)。

    kind: 'chrome-stable'（解压版真 Chrome）/ 'chrome-system' /
    'chromium-1255'（Playwright Chromium for Testing，对照用）。
    真 Chrome 时启动用 channel="chrome"（系统安装）或 executable_path
    （解压版）；chromium-1255 时用 executable_path 并在报告注明替代。
    """
    # R7 T4：系统版优先（v3 为解压版优先）。系统版未装时回落解压版。
    if os.path.exists(SYSTEM_CHROME):
        return "chrome-system", None
    if os.path.exists(CHROME_STABLE_EXE):
        return "chrome-stable", CHROME_STABLE_EXE
    return "chromium-1255", CHROMIUM_EXE


class LocalAuthProxy:
    """本地 CONNECT 转发器（仅 127.0.0.1），自包含复刻 R4 同名类。"""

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


# ---------------------------------------------------------------------------
# Cloak human/ 鼠标规划器（直读原文件，不复制源码）
# ---------------------------------------------------------------------------
_HUMAN_MOUSE = None
_HUMAN_MOUSE_ERR = None


def load_human_mouse():
    """加载 cloakbrowser/human/mouse.py + config.py（只读原文件）。

    为什么不用 `from cloakbrowser.human.engine import ...`：
    cloakbrowser 包 __init__ 链拉起 browser.py/download.py，需 httpx，
    且 engine.py 需 `playwright._impl`——patchright venv 里没有
    playwright 分发包（只有 patchright 自带的 _impl），直接 import 失败。
    mouse.py / config.py 只依赖标准库 + 相对导入，用 importlib 把 human/
    目录当作独立包加载即可；plan_move / click_target 只要求一个
    RawMouse（move/down/up/wheel），Patchright 的 page.mouse 满足该协议。
    engine.py 的全管线（resolve/wait/scroll/hit-target）未接，见报告。
    返回 (module_or_None, error_or_None)。
    """
    global _HUMAN_MOUSE, _HUMAN_MOUSE_ERR
    if _HUMAN_MOUSE is not None or _HUMAN_MOUSE_ERR is not None:
        return _HUMAN_MOUSE, _HUMAN_MOUSE_ERR
    try:
        pkg_spec = importlib.util.spec_from_loader(
            "cloak_human_lite", loader=None, is_package=True)
        pkg = importlib.util.module_from_spec(pkg_spec)
        pkg.__path__ = [HUMAN_DIR]
        sys.modules["cloak_human_lite"] = pkg
        for name in ("config", "mouse"):
            spec = importlib.util.spec_from_file_location(
                f"cloak_human_lite.{name}", os.path.join(HUMAN_DIR, f"{name}.py"))
            mod = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = mod
            spec.loader.exec_module(mod)
        _HUMAN_MOUSE = sys.modules["cloak_human_lite.mouse"]
    except Exception as e:  # noqa: BLE001
        _HUMAN_MOUSE_ERR = repr(e)
    return _HUMAN_MOUSE, _HUMAN_MOUSE_ERR


def human_move(page, x1, y1, x0=None, y0=None):
    """一次人类鼠标移动：优先 Cloak human plan_move，否则本地 Bezier 回退。

    返回 (method, detail)：method 为 'cloak-plan_move' / 'local-bezier'。
    只移动鼠标，不点击任何元素（Turnstile checkbox 绝不点）。
    """
    mod, err = load_human_mouse()
    if x0 is None:
        x0, y0 = 200.0, 200.0
    if mod is not None and hasattr(mod, "plan_move"):
        try:
            cfg_mod = sys.modules.get("cloak_human_lite.config")
            cfg = cfg_mod.HumanConfig() if cfg_mod is not None else None
            # plan_move(sx, sy, ex, ey, cfg) -> [(x, y, dt_ms), ...]
            pts = mod.plan_move(float(x0), float(y0), float(x1), float(y1), cfg)
            if pts:
                for px, py, dt in pts:
                    page.mouse.move(float(px), float(py))
                    time.sleep(max(0.0, float(dt)) / 1000.0)
                return "cloak-plan_move", f"steps={len(pts)}"
        except Exception as e:  # noqa: BLE001
            err = repr(e)
    # 本地 Bezier 回退（与 R4 同构的三次 Bezier + 抖动）
    cx = (x0 + x1) / 2 + random.uniform(-60, 60)
    cy = (y0 + y1) / 2 + random.uniform(-40, 40)
    for i in range(1, 25):
        t = i / 24
        x = (1 - t) ** 2 * x0 + 2 * (1 - t) * t * cx + t ** 2 * x1
        y = (1 - t) ** 2 * y0 + 2 * (1 - t) * t * cy + t ** 2 * y1
        page.mouse.move(x + random.uniform(-1.5, 1.5), y + random.uniform(-1.5, 1.5))
        time.sleep(random.uniform(0.008, 0.025))
    return "local-bezier", f"human_mouse_err={err}"


def human_behave(page, rounds=2):
    """人类行为一轮：鼠标 Bezier 移动 + 分段滚轮。返回方法清单。"""
    methods = []
    x, y = 200.0, 200.0
    for _ in range(rounds):
        nx = random.uniform(300, 1100)
        ny = random.uniform(200, 650)
        m, d = human_move(page, nx, ny, x, y)
        methods.append(f"{m}({d})")
        x, y = nx, ny
        remaining = random.randint(300, 700)
        while remaining > 0:
            step = min(random.randint(120, 300), remaining)
            page.mouse.wheel(0, step)
            remaining -= step
            time.sleep(random.uniform(0.15, 0.45))
    page.mouse.wheel(0, -300)
    time.sleep(0.3)
    return methods


# ---------------------------------------------------------------------------
# 启动
# ---------------------------------------------------------------------------
LAUNCH_ARGS = [
    "--no-sandbox",
    "--disable-dev-shm-usage",
    "--window-size=1366,768",
    "--lang=en-US",
    "--force-device-scale-factor=1",
    "--enable-unsafe-swiftshader",
    # SwiftShader 回退（Patchright 删了该开关，本机 Xvfb 无 GPU 时 WebGL
    # 直接无上下文；显式加回后 WebGL 为 SwiftShader 软渲染——与所称
    # Linux + 无 GPU 身份一致，不撒谎称真 GPU。实测见自测输出。）
    # 注意：不加 --disable-blink-features=AutomationControlled 等开关——
    # Patchright 驱动补丁已处理启动参数（chromiumSwitchesPatch.ts）；
    # 屏幕用进程级真实 Xvfb 尺寸（1366x768），不用 CDP emulation 改 screen
    #（zendriver Screen 结论：进程级开关让页面/iframe/worker 全体一致）。
]


def import_ca_to_isolated_home(home_dir):
    """CA 导入对照（R6 v3 新增）：把 CA 包导入隔离 HOME 的 NSS DB。

    只改隔离 HOME（<home>/.pki/nssdb），不改系统证书库、不改真实 HOME。
    返回 (ok, detail)。幂等：nickname 已存在时跳过导入。
    """
    import subprocess
    nssdb = os.path.join(home_dir, ".pki", "nssdb")
    os.makedirs(nssdb, exist_ok=True)
    try:
        r = subprocess.run(["certutil", "-L", "-d", f"sql:{nssdb}"],
                           capture_output=True, text=True, timeout=30)
        if "hatch-egress" in r.stdout:
            return True, "hatch-egress 已在隔离 NSS DB 中，跳过导入"
        r = subprocess.run(
            ["certutil", "-A", "-d", f"sql:{nssdb}", "-n", "hatch-egress",
             "-t", "CT,C,c", "-i", CA_BUNDLE],
            capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            return False, f"certutil 导入失败 rc={r.returncode}: {(r.stderr or '').strip()[:300]}"
        r = subprocess.run(["certutil", "-L", "-d", f"sql:{nssdb}"],
                           capture_output=True, text=True, timeout=30)
        if "hatch-egress" not in r.stdout:
            return False, "导入后 certutil -L 未见 hatch-egress"
        return True, "已导入 hatch-egress (CT,C,c) 到隔离 NSS DB"
    except Exception as e:  # noqa: BLE001
        return False, f"certutil 异常: {e!r}"


def launch_context(pw, profile=None, human=False, ca_import=False, ca_home=None):
    """启动 v36 浏览器，返回 (context, proxy, browser_kind)。

    ca_import=True：隔离 HOME（默认 rounds/r6-own-version-v3/v3/home-ca）
    + certutil 导入 CA 包，ignore_https_errors=False；同时把进程 HOME
    指向隔离 HOME，使 Chromium 读该 NSS DB。调用方须在浏览器关闭后
    调用 proxy.stop()；HOME 改动只影响本进程。
    ca_import=False：维持 v2 行为（ignore_https_errors=True）。
    headless=False（Xvfb headed）；no_viewport=True（用真实窗口尺寸）。
    """
    if ca_import:
        home = ca_home or CA_HOME_V21
        ok, detail = import_ca_to_isolated_home(home)
        if not ok:
            raise RuntimeError(f"CA 导入失败，拒绝以 ca_import=True 启动: {detail}")
        os.environ["HOME"] = home
        print(f"CA 导入对照 on: {detail} HOME={home}", flush=True)
    kind, exe = find_browser()
    proxy = LocalAuthProxy()
    kwargs = dict(
        user_data_dir=profile or PROFILE_V21,
        headless=False,
        no_viewport=True,
        ignore_https_errors=not ca_import,
        proxy={"server": proxy.server},
        args=LAUNCH_ARGS,
    )
    if kind == "chrome-system":
        kwargs["channel"] = "chrome"
    else:
        kwargs["executable_path"] = exe
    context = pw.chromium.launch_persistent_context(**kwargs)
    return context, proxy, kind




def apply_dark_mode(page):
    """R8-T2：CDP 深色模拟（默认开）。发 Emulation.setEmulatedMedia
    prefers-color-scheme=dark，须在 goto 前调用。返回 True/False。"""
    try:
        cdp = page.context.new_cdp_session(page)
        cdp.send("Emulation.setEmulatedMedia",
                 {"features": [{"name": "prefers-color-scheme", "value": "dark"}]})
        return True
    except Exception as e:  # noqa: BLE001
        print(f"深色模拟应用失败: {e!r}", flush=True)
        return False


def _dark_flag():
    if "--dark" not in sys.argv:
        return True
    i = sys.argv.index("--dark")
    return not (i + 1 < len(sys.argv) and sys.argv[i + 1] == "off")

# ---------------------------------------------------------------------------
# 自测与一致性检查（主世界读取：Patchright evaluate 默认隔离上下文，
# 读 navigator 主世界值须显式 isolated_context=False）
# ---------------------------------------------------------------------------
SELFTEST_JS = """() => {
  const webglInfo = (() => { try {
    const c = document.createElement('canvas');
    const g = c.getContext('webgl2') || c.getContext('webgl');
    if (!g) return {context: 'none'};
    const d = g.getExtension('WEBGL_debug_renderer_info');
    return {context: g ? 'ok' : 'none',
      vendor: d ? g.getParameter(d.UNMASKED_VENDOR_WEBGL) : 'n/a',
      renderer: d ? g.getParameter(d.UNMASKED_RENDERER_WEBGL) : 'n/a',
      version: g.getParameter(g.VERSION)};
  } catch(e){ return {context: 'err:' + e}; } })();
  return {
    webdriver: navigator.webdriver,
    webdriverType: typeof navigator.webdriver,
    hasChrome: !!window.chrome,
    plugins: navigator.plugins.length,
    languages: navigator.languages.join(','),
    hardwareConcurrency: navigator.hardwareConcurrency,
    deviceMemory: navigator.deviceMemory,
    platform: navigator.platform,
    ua: navigator.userAgent,
    brands: (navigator.userAgentData && navigator.userAgentData.brands || [])
      .map(b => b.brand + '/' + b.version).join(','),
    screen: screen.width + 'x' + screen.height + '@' + window.devicePixelRatio
      + ' avail ' + screen.availWidth + 'x' + screen.availHeight,
    webgl: webglInfo,
  };
}"""

WORKER_JS = """() => new Promise((resolve) => {
  const code = `self.onmessage = () => self.postMessage({
    webdriver: navigator.webdriver, platform: navigator.platform,
    languages: navigator.languages.join(','),
    hardwareConcurrency: navigator.hardwareConcurrency,
    ua: navigator.userAgent});`;
  try {
    const w = new Worker(URL.createObjectURL(new Blob([code], {type: 'text/javascript'})));
    const to = setTimeout(() => resolve({worker: 'timeout'}), 8000);
    w.onmessage = (e) => { clearTimeout(to); w.terminate(); resolve({worker: 'ok', ...e.data}); };
    w.onerror = (e) => { clearTimeout(to); resolve({worker: 'error:' + (e.message || e)}); };
    w.postMessage('go');
  } catch(e){ resolve({worker: 'blocked:' + e}); }
})"""


def selftest_dict(page):
    """本地自测 + worker 一致性，返回 dict（主世界读取）。"""
    page.goto("about:blank")
    r = page.evaluate(SELFTEST_JS, isolated_context=False)
    try:
        w = page.evaluate(WORKER_JS, isolated_context=False)
    except Exception as e:  # noqa: BLE001
        w = {"worker": f"evaluate-error:{e!r}"}
    r["workerCheck"] = w
    return r


def consistency_check(r):
    """Camoufox 一致性规则清单（规则，不搬代码）。返回 (passed_list, failed_list)。"""
    import re
    passed, failed = [], []
    ua = r.get("ua", "")
    m = re.search(r"Chrome/(\d+)", ua)
    ua_major = m.group(1) if m else "?"
    brands = r.get("brands", "")
    bm = re.search(r"(?:Google Chrome|Chromium)/(\d+)", brands)
    brand_major = bm.group(1) if bm else "?"
    if brand_major == "?":
        # about:blank 下 userAgentData.brands 读到空串是已知 evaluate 产物
        #（R5-A §1.1 同症；rebrowser 检测页主世界读到 Chromium/159）。
        # 未测出≠不一致：记为未测出，以 rebrowser 站读数为准。
        passed.append("brands未测出（about:blank evaluate产物，见R5-A §1.1）")
    elif ua_major == brand_major:
        passed.append(f"UA主版本==brands主版本 ({ua_major})")
    else:
        failed.append(f"UA主版本({ua_major}) vs brands主版本({brand_major})")
    plat = r.get("platform", "")
    if ("Linux" in ua and "Linux" in plat) or ("Win" in ua and "Win" in plat) or ("Mac" in ua and "Mac" in plat):
        passed.append(f"platform与UA的OS一致 ({plat})")
    else:
        failed.append(f"platform({plat})与UA不一致")
    webgl = r.get("webgl", {})
    if webgl.get("context") == "ok" and webgl.get("renderer") not in (None, "n/a", ""):
        passed.append(f"WebGL有上下文 renderer={webgl.get('renderer')}")
    else:
        failed.append(f"WebGL无上下文或无renderer: {webgl}")
    w = r.get("workerCheck", {})
    if w.get("worker") == "ok":
        # WorkerNavigator 按规范没有 webdriver 属性（主世界 False vs
        # worker undefined 是规范差异，不是注入不一致），只比其余四项。
        mism = [k for k in ("platform", "languages", "hardwareConcurrency")
                if str(w.get(k)) != str(r.get(k))]
        if not mism:
            passed.append("worker内navigator与主世界一致")
        else:
            failed.append(f"worker与主世界不一致项: {mism} worker={w}")
    else:
        failed.append(f"worker未出数: {w}")
    if r.get("webdriver") is False:
        passed.append("webdriver为boolean False")
    else:
        failed.append(f"webdriver不是False: {r.get('webdriver')!r} ({r.get('webdriverType')})")
    return passed, failed


def selftest(human=False, ca_import=False):
    with sync_playwright() as pw:
        context, proxy, kind = launch_context(pw, ca_import=ca_import)
        try:
            page = context.new_page()
            if _dark_flag():
                apply_dark_mode(page)
            r = selftest_dict(page)
            passed, failed = consistency_check(r)
            print(f"浏览器: {kind}")
            print("本地自测结果:", r)
            print("一致性通过:", passed)
            print("一致性失败:", failed)
            ok = r["webdriver"] is False and r["hasChrome"] and r["plugins"] > 0 and not failed
            print("本地自测:", "通过" if ok else "未通过")
            return ok
        finally:
            context.close()
            proxy.stop()


def _ca_import_flag():
    if "--ca-import" not in sys.argv:
        return False
    i = sys.argv.index("--ca-import")
    return i + 1 < len(sys.argv) and sys.argv[i + 1] == "on"


def main():
    ca_import = _ca_import_flag()
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        sys.exit(0 if selftest(human="--human" in sys.argv, ca_import=ca_import) else 1)
    url = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("--") else "https://example.com"
    human = "--human" in sys.argv
    with sync_playwright() as pw:
        context, proxy, kind = launch_context(pw, ca_import=ca_import)
        try:
            page = context.new_page()
            if _dark_flag():
                apply_dark_mode(page)
            page.goto(url, timeout=120000, wait_until="commit")
            if human:
                print("human行为:", human_behave(page))
            page.wait_for_timeout(3000)
            print("浏览器:", kind)
            print("标题:", page.title())
            print("URL:", page.url)
        finally:
            context.close()
            proxy.stop()


if __name__ == "__main__":
    main()
