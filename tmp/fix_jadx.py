# -*- coding: utf-8 -*-
"""审计 F1/F2/F9(jadx) 修复:
   F1/F2 产物新鲜度: decompile/single 只查"存在", 旧产物(2026-11-21)也能判 pass;
          给了 --out 但没给输入时, 原地复用旧目录仍 rc=0。
   F9     _scan_strings 用 split('//') 剥注释, 把字符串字面量里的 // 一起吃掉
          (实测 37 行 URL 全灭, 含 SSO client_id)。改成词法级扫描。
"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\jadx-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

# ── F9: 字符串提取改成真正的词法扫描(区分代码/字符串/注释) ──
old_scan = '''    hits = []
    pat = re.compile(r'"([^"\\\\]{' + str(min_len) + r',400})"')
    for path in glob.glob(os.path.join(root, "**", "*.java"), recursive=True):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for lineno, line in enumerate(fh, 1):
                    if "//" in line:
                        line = line.split("//", 1)[0]
                    for m in pat.finditer(line):
                        s = m.group(1)
                        if rx and not rx.search(s):
                            continue
                        hits.append({"file": os.path.relpath(path, root),
                                     "line": lineno, "text": s})
                        if limit and len(hits) >= limit:
                            return hits
        except OSError:
            continue
    return hits'''
new_scan = '''    hits = []
    for path in glob.glob(os.path.join(root, "**", "*.java"), recursive=True):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                src = fh.read()
        except OSError:
            continue
        for lineno, text in _java_string_literals(src, min_len):
            if rx and not rx.search(text):
                continue
            hits.append({"file": os.path.relpath(path, root),
                         "line": lineno, "text": text})
            if limit and len(hits) >= limit:
                return hits
    return hits


def _java_string_literals(src, min_len):
    """词法级抽取 Java 字符串字面量: 正确跳过 // 与 /* */ 注释, 且**不**在
    字符串内部误判注释。

    审计 F9: 旧实现 `line.split("//",1)[0]` 把 "https://host/x" 里的 // 当注释起点,
    后半行连同字符串一起丢掉 —— 实测真实产物 37 行 URL 字面量全灭(含 SSO client_id)。
    strip 注释和找字符串必须在同一个扫描器里做, 不能先剥再找。
    """
    out = []
    i, n, line = 0, len(src), 1
    while i < n:
        c = src[i]
        if c == "\\n":
            line += 1
            i += 1
            continue
        # 行注释
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\\n", i)
            i = n if j < 0 else j
            continue
        # 块注释
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            seg = src[i:(n if j < 0 else j + 2)]
            line += seg.count("\\n")
            i = n if j < 0 else j + 2
            continue
        # 字符字面量: 跳过, 免得 '"' 误判
        if c == "'":
            j = i + 1
            while j < n:
                if src[j] == "\\\\":
                    j += 2
                    continue
                if src[j] == "'":
                    j += 1
                    break
                j += 1
            i = j
            continue
        # 文本块 """...""" (Java 15+)
        if src.startswith('"""', i):
            j = src.find('"""', i + 3)
            seg = src[i:(n if j < 0 else j + 3)]
            if j > 0:
                body = src[i + 3:j]
                for off, ln in enumerate(body.split("\\n")):
                    if len(ln.strip()) >= min_len:
                        out.append((line + off, ln.strip()))
            line += seg.count("\\n")
            i = n if j < 0 else j + 3
            continue
        # 普通字符串
        if c == '"':
            j = i + 1
            buf = []
            while j < n:
                ch = src[j]
                if ch == "\\\\" and j + 1 < n:
                    buf.append(src[j:j + 2])
                    j += 2
                    continue
                if ch == '"':
                    break
                if ch == "\\n":
                    break
                buf.append(ch)
                j += 1
            lit = "".join(buf)
            if len(lit) >= min_len:
                out.append((line, lit))
            i = j + 1
            continue
        i += 1
    return out'''
assert old_scan in s, "scan block not found"
s = s.replace(old_scan, new_scan, 1)

# ── F1/F2: 产物新鲜度 ──
old_fresh = '''    counts = _count_sources(out_dir) if os.path.isdir(out_dir) else _count_sources("/nonexistent")

    payload = {'''
new_fresh = '''    counts = _count_sources(out_dir) if os.path.isdir(out_dir) else _count_sources("/nonexistent")

    # 审计 F1/F2: 产物"存在"不等于"这次产出的"。旧目录(2026-11-21 那批)在
    # jadx 完全没跑起来时也会被数进来, 于是 `decompile --out <旧目录>` 不给输入
    # 仍 rc=0、断言全 pass —— 把"上次的答案"当成"这次的结论"。
    # 判据: 产物目录里**本次运行之后**被改写的 .java 数必须 > 0。
    fresh = _count_fresh(out_dir, run.started_at) if os.path.isdir(out_dir) else {
        "fresh_java": 0, "newest_age_s": None}

    payload = {'''
assert old_fresh in s
s = s.replace(old_fresh, new_fresh, 1)

# 在 payload 里加 fresh 字段 + 断言
old_p = '''        "biggest_file": counts["biggest"],
        "argv": argv,'''
new_p = '''        "biggest_file": counts["biggest"],
        "fresh_java": fresh["fresh_java"],
        "newest_age_s": fresh["newest_age_s"],
        "argv": argv,'''
assert old_p in s
s = s.replace(old_p, new_p, 1)

old_a = '''    ev.assert_count(payload["source_files"], 1, "产出 >=1 个 .java")
    ev.assert_count(payload["java_bytes"], 1024, "源码总字节 >= 1 KB")
    ev.cap(payload["source_files"])'''
new_a = '''    ev.assert_count(payload["source_files"], 1, "产出 >=1 个 .java")
    ev.assert_count(payload["java_bytes"], 1024, "源码总字节 >= 1 KB")
    ev.assert_count(payload["fresh_java"], 1,
                    "本次运行改写的 .java >= 1 (产物新鲜度)")
    ev.cap(payload["source_files"])'''
assert old_a in s
s = s.replace(old_a, new_a, 1)

# ── cmd_single 新鲜度 ──
old_s = '''    if os.path.exists(out):
        payload["bytes"] = os.path.getsize(out)
        with open(out, encoding="utf-8", errors="replace") as fh:
            payload["chars"] = len(fh.read())
        ev.assert_count(payload["chars"], 20, "单类源码 >= 20 字符")'''
new_s = '''    if os.path.exists(out):
        payload["bytes"] = os.path.getsize(out)
        with open(out, encoding="utf-8", errors="replace") as fh:
            payload["chars"] = len(fh.read())
        # 审计 F2: 后端 spawn 失败(rc=-2)时旧文件仍在, 旧实现照样 pass。
        # 新鲜度: 文件 mtime 必须晚于本次启动。
        age = max(0.0, time.time() - os.path.getmtime(out))
        payload["output_age_s"] = round(age, 1)
        ev.assert_count(payload["chars"], 20, "单类源码 >= 20 字符")
        ev.record("产物是否本次新写", "%.1fs 前" % age, "<= 本次运行时长",
                  mode="note",
                  verdict="pass" if age <= (run.duration_ms / 1000.0) + 5 else "fail")'''
assert old_s in s
s = s.replace(old_s, new_s, 1)

# ── 新增 _count_fresh helper ──
old_h = '''def _scan_strings(root, limit, rx, min_len):'''
new_h = '''def _count_fresh(out_dir, since_ts):
    """产物目录里 mtime >= since_ts 的 .java 数, 以及最新产物的年龄(秒)。

    这是"这次真的产出了东西"的唯一硬判据: 目录存在 / 文件计数 都能被上一次的
    旧产物满足(审计 F1/F2 实测: `decompile --out logs/jadx-out` 不给输入仍 rc=0,
    source_files=5169 全是 2026-11-21 的旧文件)。mtime 不行就退化为"至少有一个
    文件比驱动启动时刻新"。
    """
    fresh = 0
    newest = None
    for p in glob.glob(os.path.join(out_dir, "**", "*.java"), recursive=True):
        try:
            mt = os.path.getmtime(p)
        except OSError:
            continue
        if newest is None or mt > newest:
            newest = mt
        if mt >= since_ts:
            fresh += 1
    age = None if newest is None else round(max(0.0, time.time() - newest), 1)
    return {"fresh_java": fresh, "newest_age_s": age}


def _scan_strings(root, limit, rx, min_len):'''
assert old_h in s
s = s.replace(old_h, new_h, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK crlf=%s" % crlf)
