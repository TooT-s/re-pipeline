# -*- coding: utf-8 -*-
"""secstring-scan: 在 .so 里找安全相关的配置键 / 凭证形态 / 端点模板。

比 grep 强的地方：按 ELF 段归位，给出 vaddr（可直接喂给 uc-batch run），
并把命中按「凭证 / 端点 / 协议 / 配置键」分类。
"""
import io
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402

CATS = [
    ("credential", [
        rb"AKIA[0-9A-Z]{16}",
        rb"LTAI[0-9A-Za-z]{12,24}",
        rb"(?i)(access[_]?key|secret[_]?key|app[_]?key|appsecret)"
        rb"[\"'\s:={1,4}][A-Za-z0-9/+_\-]{12,}",
        rb"(?i)(token|password|passwd|pwd)[\"'\s:={1,4}][A-Za-z0-9/+_\-]{10,}",
        rb"(?i)bearer\s+[A-Za-z0-9\-._~+/]{16,}",
        rb"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}",
    ]),
    ("endpoint", [
        rb"https?://[A-Za-z0-9._\-]{4,80}(?:/[A-Za-z0-9._\-/{}%:]{0,80})?",
        rb"[a-z0-9\-]{2,40}\.(?:aliyuncs|aliyun|alibaba|amazonaws|"
        rb"myqcloud|qcloud|volces|volcengine|baidubce)\.com",
    ]),
    ("protocol", [
        rb"/logstores/[^\x00]{0,60}",
        rb"x-log-[a-z]+",
        rb"x-acs-[a-z\-]+",
        rb"(?i)hmac[-_]sha(?:1|256)",
        rb"(?i)AES[-_]?(?:128|192|256)[-_]?CBC",
        rb"(?i)pkcs7|pkcs5",
    ]),
    ("config-key", [
        rb"[a-z][a-z0-9_]*(?:\.[a-z0-9_]+){2,6}",
    ]),
]


def scan(path, min_len=6, limit_per_cat=60):
    e = Elf(path)
    raw = io.open(path, "rb").read()
    loadmap = e.loadmap()

    def off2va(off):
        for lo, hi, va in loadmap:
            if lo <= off < hi:
                return va + (off - lo)
        return None

    out = {"path": path, "size": len(raw), "categories": {}}
    for cat, pats in CATS:
        found = []
        seen = set()
        for pat in pats:
            for m in re.finditer(pat, raw):
                s = m.group()
                if len(s) < min_len or len(s) > 200:
                    continue
                try:
                    txt = s.decode("utf-8", "ignore")
                except Exception:
                    continue
                if "\x00" in txt or txt in seen:
                    continue
                # 过滤明显噪声：必须含字母或数字，且不能全是同字符
                if not re.search(r"[A-Za-z0-9]", txt) or len(set(txt)) < 3:
                    continue
                seen.add(txt)
                found.append({"s": txt, "off": m.start(),
                              "va": off2va(m.start())})
                if len(found) >= limit_per_cat * 3:
                    break
        # vaddr 去重 + 排序
        found.sort(key=lambda x: (x["off"]))
        out["categories"][cat] = found[:limit_per_cat]
    return out


def main():
    args = [a for a in sys.argv[1:]]
    limit = 60
    if "--limit" in args:
        i = args.index("--limit")
        limit = int(args[i + 1])
        del args[i:i + 2]
    out = []
    for p in args:
        try:
            out.append(scan(p, limit_per_cat=limit))
        except Exception as ex:
            out.append({"path": p, "error": "%s: %s"
                        % (type(ex).__name__, str(ex)[:120])})
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
