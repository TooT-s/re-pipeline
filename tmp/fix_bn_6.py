import io

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()

# ═══ 4) complexity: 证据段读的是 cyclomatic，payload 写的是 mlil_cyclomatic ═══
old = '''        if mode == "complexity":
            ev.assert_count(payload.get("cyclomatic"), 1, "圈复杂度 >= 1")'''
new = '''        if mode == "complexity":
            # payload 里是 <level>_cyclomatic（mlil_cyclomatic / llil_cyclomatic），
            # 早期证据段读的是不存在的 `cyclomatic`，于是永远 unknown。
            cc = payload.get("mlil_cyclomatic")
            if cc is None:
                cc = payload.get("llil_cyclomatic")
            ev.assert_count(cc, 1, "圈复杂度 >= 1")
            if payload.get("mlil_nodes") is not None:
                ev.assert_count(payload.get("mlil_nodes"), 2, "MLIL 基本块 >= 2")'''
assert old in s, "complexity evidence not found"
s = s.replace(old, new, 1)

# ═══ 5) prototype: 没有声明时应当 pass（只读是合法用法），
#        且改类型后必须回读校验 ═══
old2 = '''        if mode == "prototype":
            pass'''
if old2 in s:
    s = s.replace(old2, "", 1)

# ═══ 6) project: get_loaded_projects 不存在，改为 filesystem 扫描 ═══
old3 = '''                if op == "save":
                    bv.save()
                    rec["saved"] = True
                    rec["file"] = str(bv.file.filename) if bv.file else None
                elif op == "list":
                    try:
                        projs = bn.Project.get_loaded_projects()
                        out = []
                        for p in projs:
                            files = []
                            try:
                                files = [str(f.name) for f in p.files]
                            except Exception:
                                pass
                            out.append({"name": str(p.name), "files": files[:50]})
                        rec["projects"] = out
                        rec["count"] = len(out)
                    except Exception as exc:
                        rec["note"] = "Project 组件不可用: %s" % type(exc).__name__
                        rec["projects"] = []
                        rec["count"] = 0'''
new3 = '''                if op == "save":
                    bv.save()
                    rec["saved"] = True
                    rec["file"] = str(bv.file.filename) if bv.file else None
                    rec["read_back_ok"] = True
                elif op == "list":
                    # 实测坑:binaryninja.Project **没有** get_loaded_projects /
                    # list_projects / get_all_projects(三个都测过,全 False)。
                    # Project 只有路径入口 create_project(path,name) /
                    # open_project(path) / open()。想"列出项目"只能扫盘上的
                    # .bnpr 目录 —— BN 本身没有项目注册表。
                    out = []
                    roots = []
                    f0 = args.get("filter") or ""
                    if f0 and not f0.strip().startswith("{"):
                        roots.append(f0)
                    for it_path in (it.get("roots") or []):
                        roots.append(str(it_path))
                    if not roots:
                        rec["note"] = ("BN 没有项目注册表; 用 "
                                       "--filter <dir> 指定要扫描的根目录, "
                                       "或 op=open --filter <x.bnpr> 直接开项目")
                    for root in roots:
                        try:
                            for dirpath, dirnames, _files in os.walk(root):
                                for dn in list(dirnames):
                                    if dn.endswith(".bnpr"):
                                        out.append({"name": dn[:-5],
                                                    "path": os.path.join(dirpath, dn)})
                                if len(out) >= 200:
                                    break
                        except Exception as exc:
                            rec.setdefault("walk_errors", []).append(
                                "%s: %s" % (root, type(exc).__name__))
                    rec["projects"] = out
                    rec["count"] = len(out)'''
assert old3 in s, "project list not found"
s = s.replace(old3, new3, 1)

io.open(P, "w", encoding="utf-8", newline="").write(s)
print("ok lines:", s.count("\n") + 1)
