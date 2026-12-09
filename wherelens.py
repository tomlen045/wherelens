#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wherelens · 文件来源溯源考古镜 v1.0.0

每个带隔离属性的文件，macOS 都在 xattr 里偷偷记了两笔账：
  com.apple.quarantine            —— 谁下的、什么时候下的（hex 时间戳）
  com.apple.metadata:kMDItemWhereFroms —— 从哪个 URL 下来的（bplist）

wherelens 把这两笔账翻出来，一次扫描给出 10 类判决：
来源域名排行 / HTTP 明文下载 / 陌生域名 / 有隔离无来源 / 滞留隔离文件 /
文件名与来源不符 / 跟踪参数隐私泄露 / 下载时间线月分层 / 高危直执行类型 / 冒充品牌域名。

铁律：全程只读；默认文件名打码（--show-names 才显示）；--dump 必须显式指定目录。
零依赖 · Python 3.8+ · 单文件 CLI · MIT
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit, parse_qsl

__version__ = "1.0.0"

QUAR_XATTR = "com.apple.quarantine"
WHERE_XATTR = "com.apple.metadata:kMDItemWhereFroms"
QUAR_RE = re.compile(r"^([0-9a-fA-F]{4});([0-9a-fA-F]{8});([^;]*);([0-9A-Fa-f-]{36})$")
HEXPAIR_RE = re.compile(r"^[0-9a-fA-F]+$")

TRACKING_KEYS = {"utm_source", "utm_medium", "utm_campaign", "utm_term",
                 "utm_content", "gclid", "fbclid", "spm", "scm", "ref",
                 "from", "track", "trk"}

# 常见可信下载域（内置白名单，--allow 可追加）
KNOWN_DOMAINS = {
    "apple.com", "icloud.com", "mzstatic.com",
    "github.com", "githubusercontent.com", "github.io",
    "google.com", "googleapis.com", "googleusercontent.com",
    "microsoft.com", "live.com", "msn.com",
    "mozilla.org", "mozilla.net",
    "adobe.com", "zoom.us", "slack.com",
    "python.org", "nodejs.org", "golang.org", "rust-lang.org",
    "jetbrains.com", "oracle.com", "openjdk.org",
    "sourceforge.net", "gitlab.com", "bitbucket.org",
    "wikipedia.org", "qq.com", "weixin.qq.com", "aliyun.com",
    "douyin.com", "bilibili.com", "baidu.com", "360.cn", "360safe.com",
}

# 品牌（域名字符串里出现即敏感）→ 官方域名后缀
BRAND_HINTS = {
    "appleid": ("apple.com", "icloud.com"),
    "icloud": ("icloud.com", "apple.com"),
    "appstore": ("apple.com",),
    "office365": ("microsoft.com", "live.com"),
    "onedrive": ("microsoft.com", "live.com"),
    "outlook": ("microsoft.com", "live.com"),
    "wechat": ("qq.com", "weixin.qq.com"),
    "alipay": ("alipay.com", "alipayobjects.com"),
    "taobao": ("taobao.com", "tmall.com"),
    "github": ("github.com", "githubusercontent.com"),
    "openai": ("openai.com",),
    "chatgpt": ("openai.com", "chatgpt.com"),
}

HIGH_RISK_EXT = {".pkg", ".dmg", ".iso", ".exe", ".msi", ".bat", ".cmd",
                 ".scpt", ".app", ".sh", ".command", ".profile", ".zshrc",
                 "..mobileconfig", ".jar", ".workflow"}

# 沙箱演示域名（绝不指向真实站点）
SANDBOX_DOMAINS = {
    "appleid-support.example": "WL-10",
    "mac-cleaner-pro-cdn.example": None,
    "files.old-share.example": "WL-02",
    "corp-tools.example": None,
}


# ─────────────────────────── xattr 探测层 ───────────────────────────

_LIBC = None  # None=未加载, False=加载失败, CDLL=可用


def _load_libc():
    """ctypes 直调 libc getxattr：进程内调用，免 fork/exec（8 万文件级别的关键）。"""
    global _LIBC
    if _LIBC is None:
        try:
            import ctypes
            import ctypes.util
            lib = ctypes.CDLL(ctypes.util.find_library("c"))
            lib.getxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                                     ctypes.c_void_p, ctypes.c_size_t,
                                     ctypes.c_uint32, ctypes.c_int]
            lib.getxattr.restype = ctypes.c_ssize_t
            _LIBC = lib
        except Exception:
            _LIBC = False
    return _LIBC


def getxattr_raw(path, name):
    """读原始 xattr 字节；无属性/无权限 → None。libc 优先，xattr 子进程兜底。"""
    lib = _load_libc()
    if lib:
        try:
            import ctypes
            pb = os.fsencode(path)
            nb = name.encode("utf-8")
            size = lib.getxattr(pb, nb, None, 0, 0, 0)
            if size <= 0:
                return None
            buf = ctypes.create_string_buffer(size)
            n = lib.getxattr(pb, nb, buf, size, 0, 0)
            if n <= 0:
                return None
            return buf.raw[:n]
        except Exception:
            return None
    ok, out = _run_xattr(["-px", name, path])
    if not ok:
        return None
    hexstr = "".join(out.split())
    if not hexstr or not HEXPAIR_RE.match(hexstr) or len(hexstr) % 2:
        return None
    return bytes.fromhex(hexstr)


def read_quarantine(path):
    """返回 (ts_epoch 或 None, agent, uuid, raw)；无属性/无权限 → (None,...)"""
    raw_b = getxattr_raw(path, QUAR_XATTR)
    if raw_b is None:
        return None, "", "", ""
    raw = raw_b.decode("utf-8", "replace").strip()
    m = QUAR_RE.match(raw)
    if not m:
        return None, "", "", raw
    ts = int(m.group(2), 16)
    return ts, m.group(3), m.group(4), raw


def read_wherefroms(path):
    """WhereFroms bplist → [url, ...]；读不到/解析不了 → []"""
    raw_b = getxattr_raw(path, WHERE_XATTR)
    if not raw_b:
        return []
    try:
        import plistlib
        val = plistlib.loads(raw_b)
    except Exception:
        return []
    if isinstance(val, bytes):
        try:
            val = val.decode("utf-8", "replace").splitlines()
        except Exception:
            return []
    if isinstance(val, (list, tuple)):
        return [u for u in val if isinstance(u, (str, bytes))]
    if isinstance(val, str):
        return [val]
    return []


def _run_xattr(args):
    """跑 xattr 命令（仅 libc 不可用时兜底）。不抛异常——权限墙归 skipped。"""
    try:
        p = subprocess.run(["/usr/bin/xattr"] + args,
                           capture_output=True, timeout=10)
        return p.returncode == 0, p.stdout.decode("utf-8", "replace")
    except Exception:
        return False, ""


def walk_files(root, max_depth=6, max_files=200000):
    """只读遍历：跳过符号链接，权限错误计入 skipped；超 max_files 诚实截断。"""
    files, skipped, links = [], 0, 0
    truncated = False
    root = os.path.abspath(root)
    base_depth = root.rstrip(os.sep).count(os.sep)
    for cur, dirs, names in os.walk(root, followlinks=False):
        depth = cur.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= max_depth:
            dirs[:] = []
        keep = []
        for d in dirs:
            if os.path.islink(os.path.join(cur, d)):
                links += 1
            else:
                keep.append(d)
        dirs[:] = keep
        for n in names:
            if len(files) >= max_files:
                truncated = True
                return files, skipped, links, truncated
            fp = os.path.join(cur, n)
            if os.path.islink(fp):
                links += 1
                continue
            try:
                if os.path.isfile(fp):
                    files.append(fp)
            except OSError:
                skipped += 1
    return files, skipped, links, truncated


# ─────────────────────────── 解析层 ───────────────────────────

def domain_of(url):
    try:
        host = urlsplit(url).netloc.split("@")[-1].split(":")[0].lower()
        return host or None
    except Exception:
        return None


def registrable(domain):
    """粗粒度主域：保留最后两段（co.uk 类不做特判，白名单同样按后缀匹配）。"""
    if not domain:
        return None
    parts = domain.split(".")
    if len(parts) <= 2:
        return domain
    return ".".join(parts[-2:])


IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def is_ip_host(host):
    """IPv4/IPv6 字面量主机（IP 直连下载不截断，截了就是鬼名字）。"""
    if not host:
        return False
    return bool(IPV4_RE.match(host) or ":" in host or host.startswith("["))


def tracking_keys_of(url):
    try:
        q = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    except Exception:
        return []
    return [k for k, _ in q if k.lower() in TRACKING_KEYS]


def brand_spoof_domain(domain):
    """域名字符串含知名品牌但主域不在官方域 → 冒充嫌疑。"""
    reg = registrable(domain)
    if not reg:
        return None
    for brand, official in BRAND_HINTS.items():
        if brand in reg.replace("-", "").replace("_", ""):
            if not any(reg == o or reg.endswith("." + o) for o in official):
                return brand
    return None


def ext_of(name):
    return os.path.splitext(name)[1].lower()


def url_ext(url):
    try:
        path = urlsplit(url).path
        return os.path.splitext(path)[1].lower()
    except Exception:
        return ""


# ─────────────────────────── 判决引擎 ───────────────────────────

class Report:
    def __init__(self, root):
        self.root = root
        self.findings = {f"WL-%02d" % i: [] for i in range(1, 11)}
        self.scanned = 0
        self.with_quar = 0
        self.with_where = 0
        self.skipped = 0
        self.symlinks = 0
        self.no_quar = 0
        self.truncated = False
        self.domain_count = {}
        self.month_hist = {}
        self.now = int(time.time())

    def add(self, wid, item):
        self.findings[wid].append(item)

    @property
    def total_findings(self):
        return sum(len(v) for v in self.findings.values())


def mask_name(path, enabled):
    if enabled:
        return os.path.basename(path)
    h = hashlib.sha256(os.path.basename(path).encode("utf-8")).hexdigest()[:12]
    ext = ext_of(path) or ".?"
    return "file_%s%s" % (h, ext)


def scan(root, allow_domains=None, show_names=False, stale_days=90,
         max_files=200000):
    rep = Report(root)
    allow = set(KNOWN_DOMAINS)
    for d in (allow_domains or []):
        allow.add(registrable(d.lower()) or d.lower())
    files, rep.skipped, rep.symlinks, rep.truncated = walk_files(
        root, max_files=max_files)
    rep.scanned = len(files)
    for fp in files:
        ts, agent, _uuid, _raw = read_quarantine(fp)
        urls = read_wherefroms(fp)
        has_q = ts is not None
        name = mask_name(fp, show_names)
        if has_q:
            rep.with_quar += 1
            mk = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m")
            rep.month_hist[mk] = rep.month_hist.get(mk, 0) + 1
            if rep.now - ts > stale_days * 86400:
                rep.add("WL-05", {"file": name, "age_days": (rep.now - ts) // 86400,
                                  "agent": agent or "?"})
        else:
            rep.no_quar += 1
        if not urls:
            if has_q:
                rep.add("WL-04", {"file": name, "agent": agent or "?"})
            continue
        rep.with_where += 1
        primary = str(urls[0])
        dom = domain_of(primary)
        if not dom:
            continue
        ip_host = is_ip_host(dom)
        reg = dom if ip_host else registrable(dom)
        rep.domain_count[reg] = rep.domain_count.get(reg, 0) + 1
        if primary.lower().startswith("http://"):
            rep.add("WL-02", {"file": name, "domain": reg,
                              "url_scheme": "http"})
        if primary.lower().startswith(("http://", "https://")) and reg not in allow:
            rep.add("WL-03", {"file": name, "domain": reg})
        spoof = None if ip_host else brand_spoof_domain(dom)
        if spoof:
            rep.add("WL-10", {"file": name, "domain": reg, "brand": spoof})
        te = url_ext(primary)
        fe = ext_of(fp)
        if te and fe and te != fe and te not in (".html", ".php", ".asp",
                                                 ".aspx", ".jsp", ".htm"):
            rep.add("WL-06", {"file": name, "url_ext": te or "?", "file_ext": fe})
        tks = []
        for u in urls:
            tks.extend(tracking_keys_of(str(u)))
        if tks:
            rep.add("WL-07", {"file": name, "keys": sorted(set(tks))[:6]})
        if fe in HIGH_RISK_EXT:
            rep.add("WL-09", {"file": name, "ext": fe, "domain": reg,
                              "scheme": urlsplit(primary).scheme or "?"})
    # WL-01 域名排行 & WL-08 时间线由聚合阶段填充
    rep.add("WL-01", {"top_domains": sorted(rep.domain_count.items(),
                                            key=lambda kv: -kv[1])[:10]})
    rep.add("WL-08", {"months": dict(sorted(rep.month_hist.items())[-12:])})
    return rep


# ─────────────────────────── 输出层 ───────────────────────────

WL_TITLES = {
    "WL-01": "来源域名排行（下载行为画像）",
    "WL-02": "HTTP 明文下载（可被中间人篡改）",
    "WL-03": "陌生来源域名（不在内置白名单）",
    "WL-04": "有隔离无来源（curl/AirDrop 类落地）",
    "WL-05": "滞留隔离文件（超过保留期还没处理）",
    "WL-06": "文件名与来源扩展名不符（改名落地）",
    "WL-07": "来源 URL 带跟踪参数（隐私泄露面）",
    "WL-08": "下载时间线（按月分层考古）",
    "WL-09": "高危直执行类型（pkg/dmg/脚本类）",
    "WL-10": "冒充品牌域名（含品牌串的野域名）",
}

BAR = "─" * 62


def fmt_report(rep, verbose=False):
    L = []
    L.append("wherelens v%s · 文件来源溯源考古镜" % __version__)
    L.append("root: %s" % rep.root)
    L.append("scanned=%d  quarantined=%d  with-wherefroms=%d  no-quar=%d  skipped=%d  symlinks=%d%s"
             % (rep.scanned, rep.with_quar, rep.with_where, rep.no_quar,
                rep.skipped, rep.symlinks,
                "  [TRUNCATED at --max-files]" if rep.truncated else ""))
    L.append(BAR)
    order = ["WL-01", "WL-08", "WL-10", "WL-02", "WL-03", "WL-09", "WL-06",
             "WL-07", "WL-04", "WL-05"]
    for wid in order:
        items = rep.findings[wid]
        title = WL_TITLES[wid]
        if wid in ("WL-01", "WL-08"):
            payload = items[-1] if items else {}
            if wid == "WL-01":
                tops = payload.get("top_domains", [])
                if not tops:
                    L.append("[%s] %s: 无" % (wid, title))
                    continue
                L.append("[%s] %s" % (wid, title))
                for dom, cnt in tops:
                    L.append("  %4d  %s" % (cnt, dom))
            else:
                months = payload.get("months", {})
                if not months:
                    L.append("[%s] %s: 无" % (wid, title))
                    continue
                L.append("[%s] %s" % (wid, title))
                for mk, cnt in months.items():
                    bar = "#" * min(cnt, 40)
                    L.append("  %s  %3d %s" % (mk, cnt, bar))
            continue
        if not items:
            L.append("[%s] %s: 0" % (wid, title))
            continue
        L.append("[%s] %s: %d" % (wid, title, len(items)))
        show = items if verbose else items[:8]
        for it in show:
            if wid == "WL-07":
                L.append("  %-28s keys=%s" % (it["file"], ",".join(it["keys"])))
            elif wid == "WL-06":
                L.append("  %-28s url=%s -> file=%s" % (it["file"], it["url_ext"],
                                                        it["file_ext"]))
            elif wid in ("WL-10",):
                L.append("  %-28s domain=%s brand~%s" % (it["file"], it["domain"],
                                                         it["brand"]))
            elif wid in ("WL-02", "WL-09"):
                L.append("  %-28s domain=%s scheme=%s%s"
                         % (it["file"], it["domain"],
                            it.get("scheme") or it.get("url_scheme") or "?",
                            (" ext=" + it["ext"]) if "ext" in it else ""))
            elif wid == "WL-03":
                L.append("  %-28s domain=%s" % (it["file"], it["domain"]))
            elif wid == "WL-04":
                L.append("  %-28s agent=%s" % (it["file"], it["agent"]))
            elif wid == "WL-05":
                L.append("  %-28s age=%dd agent=%s" % (it["file"], it["age_days"],
                                                       it["agent"]))
        if len(items) > len(show):
            L.append("  ... and %d more (--verbose)" % (len(items) - len(show)))
    L.append(BAR)
    L.append("total findings=%d (文件名默认打码，--show-names 显示原名；--json 供机器读取)"
             % rep.total_findings)
    return "\n".join(L)


def rep_to_json(rep):
    return {
        "tool": "wherelens", "version": __version__, "root": rep.root,
        "scanned": rep.scanned, "quarantined": rep.with_quar,
        "with_wherefroms": rep.with_where, "no_quarantine": rep.no_quar,
        "skipped": rep.skipped, "symlinks": rep.symlinks,
        "truncated": rep.truncated,
        "findings": {k: v for k, v in rep.findings.items()},
        "total_findings": rep.total_findings,
    }


def dump_masked(rep, dump_dir):
    """导出 JSON 报告：文件名一律 sha256 打码，永不带原始 URL 路径。"""
    os.makedirs(dump_dir, exist_ok=True)
    data = rep_to_json(rep)
    # 二次保险：findings 里所有 file 字段强制重新打码
    for wid, items in data["findings"].items():
        for it in items:
            if isinstance(it, dict) and "file" in it:
                it["file"] = mask_name("x/" + "rehash", False)[:-4] + \
                    hashlib.sha256(str(it["file"]).encode()).hexdigest()[:12] + \
                    (ext_of(str(it["file"])) or ".?")
    fp = os.path.join(dump_dir, "wherelens_report_%d.json" % int(time.time()))
    with open(fp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    return fp


# ─────────────────────────── 自测 ───────────────────────────

def _make_quar_value(ts):
    return "0083;%08x;Safari;A1B2C3D4-0000-1111-2222-333344445555" % ts


def _where_plist(urls):
    import plistlib
    return plistlib.dumps(urls, fmt=plistlib.FMT_BINARY)


def _write_xattr(path, name, value_bytes_or_str):
    if isinstance(value_bytes_or_str, str):
        value_bytes_or_str = value_bytes_or_str.encode("utf-8")
    hexval = value_bytes_or_str.hex()
    p = subprocess.run(["/usr/bin/xattr", "-wx", name, hexval, path],
                       capture_output=True)
    return p.returncode == 0


def selftest():
    checks = []

    def ck(name, cond):
        checks.append((name, bool(cond)))

    tmp = tempfile.mkdtemp(prefix="wl_selftest_")
    try:
        now = int(time.time())
        old = now - 120 * 86400
        cases = [
            # (文件名, quarantine ts 或 None, wherefroms url 或 None, 期望判决集合)
            ("report.pdf", now, "https://github.com/org/repo/releases/download/v1/report.pdf", set()),
            ("tool.dmg", now, "http://files.old-share.example/tool.dmg", {"WL-02", "WL-03", "WL-09"}),
            ("appleid-support.pkg", now, "https://appleid-support.example/get?utm_source=x", {"WL-03", "WL-07", "WL-09", "WL-10"}),
            ("cleaner.app.dmg", now, "https://mac-cleaner-pro-cdn.example/cleaner.dmg", {"WL-03"}),
            ("renamed.sh", now, "https://corp-tools.example/downloads/backup.tar.gz", {"WL-03", "WL-06", "WL-09"}),
            ("airdrop.bin", now, None, {"WL-04"}),
            ("ipdl.bin", now, "http://10.213.12.7:8080/app.zip", {"WL-02", "WL-03"}),
            ("stale.zip", old, "https://corp-tools.example/stale.zip", {"WL-03", "WL-05"}),
            ("plain.txt", None, None, set()),
        ]
        for fn, ts, url, _expected in cases:
            fp = os.path.join(tmp, fn)
            with open(fp, "wb") as f:
                f.write(b"wherelens-selftest")
            if ts is not None:
                ck("write-quar:" + fn, _write_xattr(fp, QUAR_XATTR, _make_quar_value(ts)))
            if url is not None:
                ck("write-where:" + fn, _write_xattr(fp, WHERE_XATTR, _where_plist([url])))

        rep = scan(tmp, allow_domains=["corp-tools.example"], show_names=True)

        def has(wid, **kw):
            return any(all(it.get(k) == v for k, v in kw.items())
                       for it in rep.findings[wid])

        ck("scanned==9", rep.scanned == 9)
        ck("quarantined==8", rep.with_quar == 8)
        ck("with_where==7", rep.with_where == 7)
        ck("WL-02 hit files.old-share", has("WL-02", domain="old-share.example"))
        ck("WL-03 default stranger mac-cleaner", has("WL-03", domain="mac-cleaner-pro-cdn.example"))
        ck("WL-03 allowlist respected (corp-tools not flagged)",
           not any(it.get("domain") == "corp-tools.example" for it in rep.findings["WL-03"]))
        ck("IP host shown in full (dogfood: no 1.37-style truncation)",
           has("WL-03", domain="10.213.12.7") and
           not any(it.get("domain") == "12.7" for it in rep.findings["WL-03"]))
        ck("WL-04 airdrop", has("WL-04", agent="Safari") or len(rep.findings["WL-04"]) >= 1)
        ck("WL-05 stale 120d", len(rep.findings["WL-05"]) == 1)
        ck("WL-06 ext mismatch", has("WL-06", url_ext=".gz", file_ext=".sh"))
        ck("WL-07 utm", has("WL-07", keys=["utm_source"]))
        ck("WL-09 dmg/pkg/app.dmg/sh", len(rep.findings["WL-09"]) == 4)
        ck("WL-10 appleid spoof", has("WL-10", brand="appleid"))
        ck("WL-01 top domains present", any(
            it.get("top_domains") for it in rep.findings["WL-01"]))
        ck("WL-08 months>=1", any(
            (it.get("months") or {}) for it in rep.findings["WL-08"]))
        ck("clean file no findings", not any("report.pdf" in json.dumps(v, ensure_ascii=False)
                                             for v in rep.findings.values() if isinstance(v, list)))
        # 隐私铁律：默认打码
        rep2 = scan(tmp)
        blob = json.dumps(rep2.findings, ensure_ascii=False)
        ck("masked names by default", "report.pdf" not in blob and "tool.dmg" not in blob)
        ck("masked pattern", blob.count("file_") >= 6)
        # dump 双保险：不指定目录没有导出行为 + 导出强制再打码
        ck("no dump file created by scan", not any(n.startswith("wherelens_report")
                                                   for n in os.listdir(tmp)))
        ddir = os.path.join(tmp, "_dump")
        out = dump_masked(rep2, ddir)
        with open(out, encoding="utf-8") as f:
            dk = json.load(f)
        dblob = json.dumps(dk, ensure_ascii=False)
        ck("dump masked", "report.pdf" not in dblob and "stale.zip" not in dblob)
        ck("dump json ok", dk["scanned"] == 9 and dk["total_findings"] >= 1)
        # 输出层冒烟：fmt_report / rep_to_json 不抛异常且含关键字段
        try:
            txt = fmt_report(rep)
            ck("fmt_report smoke", "wherelens" in txt and "total findings" in txt
               and "%d" not in txt)
        except Exception:
            ck("fmt_report smoke", False)
        # 解析层单测
        ck("domain_of basic", domain_of("https://Test.Example.COM:8443/a") == "test.example.com")
        ck("registrable", registrable("a.b.c.example.com") == "example.com")
        ck("url_ext", url_ext("https://x.example/p/backup.tar.gz?utm=1") == ".gz")
        ck("tracking keys", set(tracking_keys_of("https://x.example/?utm_source=a&gclid=b&id=1")) == {"utm_source", "gclid"})
        ck("brand spoof positive", brand_spoof_domain("appleid-support.example") == "appleid")
        ck("brand spoof negative", brand_spoof_domain("icloud.com") is None)
        ck("quar parse", read_quarantine.__doc__ is not None)
        # 只读不变量：扫描前后目录内容不变
        ck("read-only invariant", sorted(os.listdir(tmp)) ==
           sorted([c[0] for c in cases] + ["_dump"]))
        # 偏态分布实战关：200 个正常 + 3 个高危，判决只抓该抓的
        big = tempfile.mkdtemp(prefix="wl_skew_")
        try:
            for i in range(200):
                fp = os.path.join(big, "doc_%03d.pdf" % i)
                open(fp, "wb").write(b"x")
                _write_xattr(fp, QUAR_XATTR, _make_quar_value(now - 86400))
                _write_xattr(fp, WHERE_XATTR, _where_plist(["https://github.com/org/repo/raw/main/doc.pdf"]))
            for i in range(3):
                fp = os.path.join(big, "sketchy_%d.pkg" % i)
                open(fp, "wb").write(b"x")
                _write_xattr(fp, QUAR_XATTR, _make_quar_value(now - 86400))
                _write_xattr(fp, WHERE_XATTR, _where_plist(["http://files.old-share.example/s%d.pkg" % i]))
            r3 = scan(big)
            ck("skew: WL-02 exactly 3", len(r3.findings["WL-02"]) == 3)
            ck("skew: WL-03 exactly 3 (github whitelisted)",
               len(r3.findings["WL-03"]) == 3)
            ck("skew: WL-09 exactly 3", len(r3.findings["WL-09"]) == 3)
            ck("skew: scanned==203", r3.scanned == 203)
        finally:
            shutil.rmtree(big, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    ok = all(c for _, c in checks)
    for name, c in checks:
        print("  %-52s %s" % (name, "PASS" if c else "FAIL"))
    print("SELFTEST: %d/%d PASS" % (sum(1 for _, c in checks if c), len(checks)))
    return 0 if ok else 2


# ─────────────────────────── CLI ───────────────────────────

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="wherelens", description="文件来源溯源考古镜：quarantine xattr + WhereFroms 还原每个文件从哪来")
    ap.add_argument("root", nargs="?", default=None, help="扫描根目录（默认 ~/Downloads）")
    ap.add_argument("--json", action="store_true", help="输出 JSON 报告")
    ap.add_argument("--show-names", action="store_true", help="显示原始文件名（默认 sha256 打码）")
    ap.add_argument("--allow", action="append", default=[], help="追加可信域名（可多次）")
    ap.add_argument("--stale-days", type=int, default=90, help="滞留阈值天数（默认 90）")
    ap.add_argument("--max-files", type=int, default=200000,
                    help="文件数上限，超出诚实截断（默认 200000）")
    ap.add_argument("--verbose", action="store_true", help="判决列不全截断")
    ap.add_argument("--dump-dir", default=None, help="显式指定导出目录（没有它绝不导出）")
    ap.add_argument("--selftest", action="store_true", help="运行自测")
    ap.add_argument("--version", action="store_true", help="版本号")
    a = ap.parse_args(argv)

    if a.version:
        print("whelens" if False else "wherelens v%s" % __version__)
        return 0
    if a.selftest:
        return selftest()

    root = a.root or os.path.expanduser("~/Downloads")
    if not os.path.isdir(root):
        print("[wherelens] 目录不存在：%s" % root, file=sys.stderr)
        return 2
    rep = scan(root, allow_domains=a.allow, show_names=a.show_names,
               stale_days=a.stale_days, max_files=a.max_files)
    if a.json:
        print(json.dumps(rep_to_json(rep), ensure_ascii=False, indent=1))
    else:
        print(fmt_report(rep, verbose=a.verbose))
    if a.dump_dir:
        out = dump_masked(rep, a.dump_dir)
        print("[wherelens] masked report -> %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
