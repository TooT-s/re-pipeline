# -*- coding: utf-8 -*-
"""把 4 个新动词接进 ops/jadx-batch.py：

  usages        -> probe query "usages"       (要 target)
  deps          -> probe query "deps"         (要 target)
  nodes-at      -> probe query "nodes-at"     (要 target + --position)
  method-detail -> probe query "method-detail"(要 target + --name)

同时补一个 `--position` 开关（原文件没有）。
"""
import io

p = r"ops/jadx-batch.py"
s = io.open(p, encoding="utf-8", newline="").read()
s = s.replace("\r\n", "\n")

# ── 1) SEMANTIC_QUERIES ────────────────────────────────────────────────
OLD = '''    "rename-variable": "rename-variable",
}'''
NEW = '''    "rename-variable": "rename-variable",
    # ---- 2026-12-05: jadx.api 里旧 26 动词一个都没用到的 4 个能力 ----
    # usages:        getUsageMap + getUsePlacesFor (字符偏移级的引用图, CLI 拿不到)
    # deps:          getDependencies + getTotalDepsCount + getInlinedClasses
    #                + getAccessInfo + getJavaPackage (类级依赖边)
    # nodes-at:      getJavaNodeAtPosition/getClosestJavaNode/getEnclosingNode
    #                (按字符偏移反查; 实测 md.getNodeAt() 恒 null, 不等价)
    # method-detail: getOverrideRelatedMethods + getUnresolvedUsed + 参数/返回
    "usages": "usages",
    "deps": "deps",
    "nodes-at": "nodes-at",
    "method-detail": "method-detail",
}'''
assert OLD in s
s = s.replace(OLD, NEW, 1)

# ── 2) TARGET_QUERIES ──────────────────────────────────────────────────
OLD = '''TARGET_QUERIES = ("xrefs", "members", "method", "resource", "smali",
                  "rename-class", "rename-method", "rename-field",
                  "rename-package", "rename-variable")'''
NEW = '''TARGET_QUERIES = ("xrefs", "members", "method", "resource", "smali",
                  "rename-class", "rename-method", "rename-field",
                  "rename-package", "rename-variable",
                  "usages", "deps", "nodes-at", "method-detail")'''
assert OLD in s
s = s.replace(OLD, NEW, 1)

# ── 3) 透传 --position ─────────────────────────────────────────────────
OLD = '''    if getattr(args, "name", ""):
        argv += ["--name", args.name]'''
NEW = '''    if getattr(args, "name", ""):
        argv += ["--name", args.name]
    # nodes-at 的字符偏移。JadxProbe 用 parseInt(opt.get("position"), -1),
    # 负数直接报用法错 —— 所以没给就不传, 让 probe 说清缺什么。
    if getattr(args, "position", ""):
        argv += ["--position", str(args.position)]'''
assert OLD in s
s = s.replace(OLD, NEW, 1)

# ── 4) 判据 _judge_gap_mode 追加 4 个分支 ──────────────────────────────
OLD = '''    elif mode in RENAME_MODES:'''
NEW = '''    elif mode == "usages":
        # usage_count 是 {偏移->节点} 的条数; in_count 是"谁引用了本类"。
        # 两者都为 0 是**合法结论**（叶子类/死代码），不是失败 ——
        # 但必须证明代码被真的加载了（code_chars > 0）。
        ev.assert_count(payload.get("code_chars"), 1, "类代码已加载")
        ev.cap(payload.get("code_chars"))
        ev.assert_note("出边数(谁引用本类)", payload.get("in_count"))
        ev.assert_note("代码内引用点数", payload.get("usage_count"))
        if payload.get("usage_error"):
            ev.assert_unknown("usage map 可读", payload["usage_error"])
        if payload.get("in_error"):
            ev.assert_unknown("getUseIn 可读", payload["in_error"])
    elif mode == "deps":
        ev.assert_nonempty(payload.get("class"), "定位到类")
        # getJavaPackage() 对匿名/合成类返回 null —— 实测 a.a 就是 null。
        # 那是 jadx 的真值, 不是缺陷, 所以用 note 记而不当判据。
        ev.assert_note("java_package 为 null", payload.get("java_package_null"))
        ev.assert_note("total_deps", payload.get("total_deps"))
        ev.assert_note("dep_count", payload.get("dep_count"))
        if payload.get("deps_error"):
            ev.assert_unknown("依赖图可读", payload["deps_error"])
        else:
            # 有 dep_count 就必须 >= total_deps 的一致性: total 是递归计数,
            # 直接边 dep_count 不可能超过它。超了说明 API 语义被误解。
            dc = payload.get("dep_count") or 0
            td = payload.get("total_deps") or 0
            ev.record("dep_count <= total_deps", dc <= td, True)
    elif mode == "nodes-at":
        if payload.get("error"):
            ev.assert_unknown("偏移反查可完成", payload["error"])
        else:
            ev.assert_count(payload.get("code_chars"), 1, "类代码已加载")
            ev.assert_nonempty(payload.get("context"), "偏移处有上下文")
            # **核心判据**: getJavaNodeAtPosition 必须给出节点。
            # 这条正是用来证伪 md.getNodeAt() 恒 null 的那个 bug。
            ev.assert_nonempty(payload.get("at"), "getJavaNodeAtPosition 返回节点")
            ev.assert_note("metadata_nodeAt 可用", payload.get("metadata_nodeAt_usable"))
            ev.assert_note("source_line", payload.get("source_line"))
    elif mode == "method-detail":
        if payload.get("error"):
            ev.assert_unknown("方法详情可读", payload["error"])
        else:
            ev.assert_nonempty(payload.get("method"), "定位到方法")
            ev.assert_note("override_count", payload.get("override_count"))
            ev.assert_note("unresolved_count", payload.get("unresolved_count"))
            ev.assert_note("arg_count", payload.get("arg_count"))
            if payload.get("override_error"):
                ev.assert_unknown("重写关系可读", payload["override_error"])
    elif mode in RENAME_MODES:'''
assert OLD in s
s = s.replace(OLD, NEW, 1)

# ── 5) VERBS 元组 ──────────────────────────────────────────────────────
OLD = '''         "rename-package", "rename-variable")'''
NEW = '''         "rename-package", "rename-variable",
         # 2026-12-05: jadx.api 深挖出来的 4 个能力
         "usages", "deps", "nodes-at", "method-detail")'''
assert OLD in s
s = s.replace(OLD, NEW, 1)

# ── 6) NEEDS_TARGET ────────────────────────────────────────────────────
OLD = '''NEEDS_TARGET = ("single", "search", "xrefs", "members", "method",
                "resource", "smali", "rename-class", "rename-method",
                "rename-field", "rename-package", "rename-variable")'''
NEW = '''NEEDS_TARGET = ("single", "search", "xrefs", "members", "method",
                "resource", "smali", "rename-class", "rename-method",
                "rename-field", "rename-package", "rename-variable",
                "usages", "deps", "nodes-at", "method-detail")'''
assert OLD in s
s = s.replace(OLD, NEW, 1)

# ── 7) handlers 字典 ───────────────────────────────────────────────────
OLD = '''                "rename-variable": cmd_semantic}'''
NEW = '''                "rename-variable": cmd_semantic,
                "usages": cmd_semantic, "deps": cmd_semantic,
                "nodes-at": cmd_semantic, "method-detail": cmd_semantic}'''
assert OLD in s
s = s.replace(OLD, NEW, 1)

# ── 8) argparse 加 --position ──────────────────────────────────────────
OLD = '''help="method: 方法名（JadxProbe 的 q_method 必需此参数）")'''
NEW = '''help="method: 方法名（JadxProbe 的 q_method 必需此参数）")
    ap.add_argument("--position", default="",
                    help="nodes-at: 类代码里的字符偏移（0 起始）")'''
assert OLD in s
s = s.replace(OLD, NEW, 1)

io.open(p, "w", encoding="utf-8", newline="").write(s)
print("patched jadx-batch.py, chars:", len(s))
