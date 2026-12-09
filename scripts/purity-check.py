#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""purity-check.py — 最小版单用途地区探针（CloakBrowser 实验室，R22 新建）。

任务书 §二（父级已定）：只做地区/时区/ASN 现测，低频使用。
逻辑与实验室现有的 region-check.sh 相同（经 :18080 代理请求 ip-api），
但以可执行脚本形式落盘，并收紧为：
  - 只请求 fields=status,timezone,city,regionName,country,isp,as ——
    不请求 `query` 字段，响应本身就不含出口 IP；
  - 原始响应体只进内存解析、随后立即丢弃，**永不落盘、永不打印**；
    只输出白名单字段（时区/城市/地区/国家/ISP/ASN 号）；
  - 单次探测，无重试；超时/非 200/非 success 一律记为“未验证”
    （fallback-default），不硬刷、不猜地区。

用法：
  python3 purity-check.py [--log <path>]        # 经 :18080 探一次
  python3 purity-check.py --selftest            # 离线自检：不联网，
                                                # 用内置样例响应验证只输出白名单字段
输出（单行，只含白名单字段）：
  TZ=<tz>|CITY=<city>|REGION=<region>|COUNTRY=<country>|ISP=<isp>|ASN=<as-number>|SRC=ip-api-via-18080
失败时：
  TZ=America/Los_Angeles|CITY=|REGION=|COUNTRY=|ISP=|ASN=|SRC=fallback-default|STATUS=unverified-<reason>
约束：免注册、免付费、不绑卡、不碰老板账号、不登录任何账号；
出口 IP 全值、key/claim 完整值严禁写入任何文件/日志/报告。
"""
import argparse
import json
import subprocess
import sys
import tempfile
import os

PROXY = "http://127.0.0.1:18080"
URL = "http://ip-api.com/json/?fields=status,timezone,city,regionName,country,isp,as"
TIMEOUT_S = 30
FALLBACK_TZ = "America/Los_Angeles"

# 白名单字段：只输出这些，响应里的其它一切字段（含可能出现的 IP 形值）一律丢弃。
ALLOWED = ("timezone", "city", "regionName", "country", "isp", "as")


def render(d):
    """只从已解析字典里取白名单字段，拼单行输出。d 为 None 表示未验证。"""
    if not d or d.get("status") != "success":
        return (f"TZ={FALLBACK_TZ}|CITY=|REGION=|COUNTRY=|ISP=|ASN=|"
                f"SRC=fallback-default|STATUS=unverified")
    as_field = (d.get("as") or "")
    asn = as_field.split()[0] if as_field.split() else ""
    city = (d.get("city") or "").replace(" ", "_")
    region = (d.get("regionName") or "").replace(" ", "_")
    country = (d.get("country") or "").replace(" ", "_")
    isp = (d.get("isp") or "").replace(" ", "_")
    return (f"TZ={d.get('timezone') or ''}|CITY={city}|REGION={region}|"
            f"COUNTRY={country}|ISP={isp}|ASN={asn}|SRC=ip-api-via-18080")


def probe_once():
    """经 :18080 单次探测。原始响应体只进临时文件、解析后立即删除。"""
    tmp = tempfile.NamedTemporaryFile(prefix="purity-check-", suffix=".json",
                                      delete=False)
    tmp_path = tmp.name
    tmp.close()
    try:
        r = subprocess.run(
            ["curl", "-s", "--max-time", str(TIMEOUT_S), "-o", tmp_path,
             "-w", "%{http_code}", "-x", PROXY, URL],
            capture_output=True, text=True, timeout=TIMEOUT_S + 10)
        http_code = (r.stdout or "").strip()
        if r.returncode != 0 or http_code != "200":
            reason = f"http-{http_code}" if http_code else f"curl-rc-{r.returncode}"
            return (f"TZ={FALLBACK_TZ}|CITY=|REGION=|COUNTRY=|ISP=|ASN=|"
                    f"SRC=fallback-default|STATUS=unverified-{reason}")
        try:
            with open(tmp_path, encoding="utf-8") as f:
                d = json.load(f)
        except Exception:
            return (f"TZ={FALLBACK_TZ}|CITY=|REGION=|COUNTRY=|ISP=|ASN=|"
                    f"SRC=fallback-default|STATUS=unverified-bad-json")
        # 只取白名单字段；其余字段（含任何 IP 形值）在此丢弃，不输出、不落盘。
        d = {k: d.get(k) for k in ALLOWED + ("status",)}
        if d.get("status") != "success":
            return (f"TZ={FALLBACK_TZ}|CITY=|REGION=|COUNTRY=|ISP=|ASN=|"
                    f"SRC=fallback-default|STATUS=unverified-api-{d.get('status') or 'unknown'}")
        return render(d)
    except subprocess.TimeoutExpired:
        return (f"TZ={FALLBACK_TZ}|CITY=|REGION=|COUNTRY=|ISP=|ASN=|"
                f"SRC=fallback-default|STATUS=unverified-timeout")
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def selftest():
    """离线自检：不联网。验证白名单渲染 + 含 IP 的响应也被剥离。"""
    sample_ok = {"status": "success", "timezone": "America/New_York",
                 "city": "New York", "regionName": "New York",
                 "country": "United States", "isp": "Example ISP",
                 "as": "AS12345 Example AS", "query": "203.0.113.7",
                 "lat": 40.7, "lon": -74.0}
    out_ok = render(sample_ok)
    assert "203.0.113.7" not in out_ok, "IP leaked into output!"
    assert "40.7" not in out_ok and "AS12345" in out_ok, "whitelist render wrong"
    assert "America/New_York" in out_ok and "New_York" in out_ok, "fields missing"
    out_fail = render({"status": "fail", "message": "reserved range"})
    assert "unverified" in out_fail and "203.0.113" not in out_fail
    out_none = render(None)
    assert out_none.startswith("TZ=America/Los_Angeles") and "unverified" in out_none
    print("selftest OK (offline, no network): " + out_ok)
    print("selftest OK (fail path): " + out_fail)
    return 0


def main():
    ap = argparse.ArgumentParser(description="minimal region purity probe via :18080 (single shot, no retry)")
    ap.add_argument("--log", default=None, help="append only the one-line result to this file")
    ap.add_argument("--selftest", action="store_true", help="offline self-test, no network")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    line = probe_once()
    print(line, flush=True)
    if args.log:
        with open(args.log, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
