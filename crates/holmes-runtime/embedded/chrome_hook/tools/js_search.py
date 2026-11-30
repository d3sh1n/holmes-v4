#!/usr/bin/env python3
"""
js_search.py — 全量脚本特征搜索（JSReverser 移植 P0-3，Python 版）

对渗透 Discovery 阶段的 JS 做关键字定位：coupon / csrf / sign / crypto 等，
秒级找出「哪个脚本里藏着哪个敏感字段」。

输入来源（四选一，可组合）：
  --har  FILE     从 HAR 提取 script 响应（优先用 HAR 内嵌 content，无需重新下载）
  --urls FILE     每行一个 script URL，逐个下载后搜索
  --page URL      抓取 HTML 页面，提取 <script src> 后下载搜索
  --dir  PATH     直接搜索本地目录下的 .js 文件（已采集的 js_index）

输出：
  -o FILE    写 js_analysis.json（默认 js_analysis.json）
  同时打印人类可读摘要到 stdout。

示例：
  python3 tools/js_search.py --har network.har -k couponcode,csrf,complimentary
  python3 tools/js_search.py --page https://example.com/ --cache .js_cache
  python3 tools/js_search.py --dir evidence/discovery_1/js_index -o hits.json

仅用标准库。只下载/读取，不上传任何数据。
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_KEYWORDS = [
    "coupon", "promo", "csrf", "token", "sign", "signature",
    "hmac", "encrypt", "decrypt", "secret", "apikey", "api_key",
    "complimentary", "crypto.subtle", "JSEncrypt", "sm2", "md5", "sha256",
]

UA = {"User-Agent": "Mozilla/5.0 (js_search; authorized testing)", "Accept-Encoding": "identity"}
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)


def fetch(url: str, max_bytes: int, cache: Path | None) -> str:
    """Download a script (or serve from cache). Returns text ('' on failure)."""
    if cache is not None:
        cache.mkdir(parents=True, exist_ok=True)
        key = hashlib.sha256(url.encode()).hexdigest()[:24] + ".js"
        cp = cache / key
        if cp.exists():
            return cp.read_text(encoding="utf-8", errors="replace")
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read(max_bytes + 1)[:max_bytes]
            if (resp.headers.get("Content-Encoding") or "").lower() == "gzip":
                raw = gzip.decompress(raw)
        text = raw.decode("utf-8", errors="replace")
        if cache is not None:
            cp.write_text(text, encoding="utf-8")
        return text
    except Exception as e:  # noqa: BLE001
        print(f"  [warn] fetch failed {url}: {e}", file=sys.stderr)
        return ""


def search_text(source: str, text: str, keywords: list[str], max_hits_per_script: int) -> list[dict]:
    hits: list[dict] = []
    if not text:
        return hits
    lower_lines = None
    lines = None
    for kw in keywords:
        if len(hits) >= max_hits_per_script:
            break
        kw_l = kw.lower()
        if lines is None:
            lines = text.splitlines()
            lower_lines = [l.lower() for l in lines]
        for i, ll in enumerate(lower_lines):
            if kw_l in ll:
                hits.append({
                    "keyword": kw,
                    "script_url": source,
                    "line": i + 1,
                    "match": lines[i].strip()[:300],
                })
                if len(hits) >= max_hits_per_script:
                    break
    return hits


def iter_har_scripts(har_path: Path, max_bytes: int, cache: Path | None):
    """Yield (url, text) for script-like entries; prefer embedded content."""
    har = json.loads(har_path.read_text(encoding="utf-8", errors="replace"))
    for entry in har.get("log", {}).get("entries", []):
        url = entry.get("request", {}).get("url", "")
        resp = entry.get("response", {})
        content = resp.get("content", {})
        mime = (content.get("mimeType") or "").lower()
        if "javascript" not in mime and not re.search(r"\.js(\?|$)", url, re.I):
            continue
        text = content.get("text") or ""
        if content.get("encoding") == "base64":
            import base64
            try:
                text = base64.b64decode(text).decode("utf-8", errors="replace")
            except Exception:
                text = ""
        if not text:
            text = fetch(url, max_bytes, cache)
        yield url, text[:max_bytes]


def main() -> int:
    ap = argparse.ArgumentParser(description="JS 特征搜索（P0-3）")
    ap.add_argument("--har", type=Path, action="append", default=[])
    ap.add_argument("--urls", type=Path, action="append", default=[])
    ap.add_argument("--page", action="append", default=[])
    ap.add_argument("--dir", type=Path, action="append", default=[])
    ap.add_argument("-k", "--keywords", default="",
                    help="逗号分隔；默认内置 coupon/csrf/sign/crypto 等")
    ap.add_argument("-o", "--out", type=Path, default=Path("js_analysis.json"))
    ap.add_argument("--cache", type=Path, default=None, help="下载缓存目录")
    ap.add_argument("--max-bytes", type=int, default=5_000_000)
    ap.add_argument("--max-hits-per-script", type=int, default=50)
    args = ap.parse_args()

    keywords = [k.strip() for k in args.keywords.split(",") if k.strip()] or DEFAULT_KEYWORDS
    sources: list[tuple[str, str]] = []  # (label, text)

    for har in args.har:
        for url, text in iter_har_scripts(har, args.max_bytes, args.cache):
            sources.append((url, text))
    for uf in args.urls:
        for line in uf.read_text(encoding="utf-8", errors="replace").splitlines():
            url = line.strip()
            if url and not url.startswith("#"):
                sources.append((url, fetch(url, args.max_bytes, args.cache)))
    for page_url in args.page:
        html = fetch(page_url, args.max_bytes, None)
        for src in SCRIPT_SRC_RE.findall(html):
            full = urllib.parse.urljoin(page_url, src)
            sources.append((full, fetch(full, args.max_bytes, args.cache)))
    for d in args.dir:
        for p in sorted(d.rglob("*.js")):
            sources.append((str(p), p.read_text(encoding="utf-8", errors="replace")[:args.max_bytes]))

    if not sources:
        ap.error("no script sources — pass --har/--urls/--page/--dir")

    hits: list[dict] = []
    for label, text in sources:
        hits.extend(search_text(label, text, keywords, args.max_hits_per_script))

    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "keywords": keywords,
        "scripts_scanned": len(sources),
        "hit_count": len(hits),
        "findings": hits,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"scanned {len(sources)} scripts, {len(hits)} hits -> {args.out}")
    for h in hits[:40]:
        print(f"  [{h['keyword']}] {h['script_url']}:{h['line']}  {h['match'][:120]}")
    if len(hits) > 40:
        print(f"  ... and {len(hits) - 40} more (see {args.out})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
