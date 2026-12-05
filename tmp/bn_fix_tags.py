# -*- coding: utf-8 -*-
"""tags 动词重写: 实测 BN 有两套 tag 命名空间 + 类型必须已注册。"""
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"

OLD = '''        op = str(args.get("action") or "list").lower()
        rows = []
        if op == "list":
            try:
                for addr, t in list(bv.get_tags())[:500]:
                    rows.append({"ea": hex(addr), "type": str(t.type),
                                 "data": str(t.data), "auto": bool(t.auto)})
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
                return payload
            payload["tag_count"] = len(rows)
            payload["tags"] = rows
            payload["tag_types"] = sorted(set(r["type"] for r in rows))
        elif op == "at":
            ea = _as_int(args.get("address") or target)
            if ea is None:
                payload["error"] = "tags at 需要地址"
                return payload
            for t in list(bv.get_tags_at(ea))[:100]:
                rows.append({"ea": hex(ea), "type": str(t.type),
                             "data": str(t.data), "auto": bool(t.auto)})
            payload["tags"] = rows
            payload["tag_count"] = len(rows)
        elif op == "add":
            ea = _as_int(args.get("address") or target)
            tt = str(args.get("text") or args.get("tag_type") or "User")
            data = str(args.get("name") or args.get("data") or "bncli")
            if ea is None:
                payload["error"] = "tags add 需要地址"
                return payload
            try:
                bv.add_tag(ea, tt, data, True)
                back = list(bv.get_tags_at(ea))
                payload["added"] = True
                payload["read_back_ok"] = any(str(t.data) == data for t in back)
                payload["tag_count"] = len(back)
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
                payload["added"] = False
        else:
            payload["error"] = "未知 action: %s" % op
            return payload
        payload["ok"] = True
        return payload'''

NEW = '''        # ── 实测真语义（2026-12-04，notepad.exe 逐条验证）──────────────────
        # 1) tag_type_name **必须是已注册类型**（bv.tag_types，notepad 有 21 个：
        #    Bookmark/Bugs/Crashes/WARP/Unimplemented Instruction (MLIL)...）。
        #    传 "Note"/"User"/"user" 时 add_tag **不抛异常但什么也不写** ——
        #    这正是旧实现 read_back_ok=False 的原因。
        # 2) 有两套独立命名空间：BinaryView 的 data tag（bv.get_tags() 返回
        #    List[(addr, Tag)]）与 Function 的 function tag（f.tags）。
        #    往 bv 加的数据标签在 f.tags 里看不到，反之亦然。
        # 3) tags_for_data / tags_for_address / tags_all_scopes / tags /
        #    tags_by_type 是**属性(list)**而不是方法 —— 调用会得到
        #    `TypeError: 'list' object is not callable`。
        # 4) Tag 对象：.type 是 TagType（str() 得 "<tag type Bookmarks: 🔖>"）、
        #    .data 是字符串、.auto 是布尔。
        op = str(args.get("action") or "list").lower()
        rows = []
        try:
            avail = sorted(str(t) for t in bv.tag_types) if bv.tag_types else []
        except Exception:
            avail = []
        payload["tag_types_available"] = avail
        payload["tag_types_count"] = len(avail)

        if op == "list":
            try:
                for addr, t in list(bv.get_tags())[:500]:
                    rows.append({"ea": hex(addr), "type": str(t.type),
                                 "data": str(t.data), "auto": bool(t.auto)})
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
                return payload
            payload["tag_count"] = len(rows)
            payload["tags"] = rows
            payload["tag_types"] = sorted(set(r["type"] for r in rows))
            if avail:
                payload["note"] = ("add 的 --text 必须是 tag_types_available "
                                   "里的名字，否则 BN 静默忽略")
        elif op == "at":
            ea = _as_int(args.get("address") or target)
            if ea is None:
                payload["error"] = "tags at 需要地址"
                return payload
            for t in list(bv.get_tags_at(ea))[:100]:
                rows.append({"ea": hex(ea), "type": str(t.type),
                             "data": str(t.data), "auto": bool(t.auto)})
            payload["tags"] = rows
            payload["tag_count"] = len(rows)
        elif op == "add":
            ea = _as_int(args.get("address") or target)
            # --text 指定类型名（位置参数 target 常被地址占用），--name 是数据
            tt = str(args.get("text") or "").strip()
            if not tt:
                # 没指定就用第一个已注册类型，并把选择理由写出来
                tt = avail[0] if avail else "Bookmark"
                payload["type_chosen"] = "default-first-available"
            if avail and tt not in avail:
                payload["error"] = ("类型 %r 未注册；可用: %s"
                                    % (tt, ", ".join(avail[:8])))
                payload["added"] = False
                return payload
            data = str(args.get("name") or "bncli")
            if ea is None:
                payload["error"] = "tags add 需要地址"
                return payload
            try:
                bv.add_tag(ea, tt, data, True)
                back = list(bv.get_tags_at(ea))
                payload["added"] = True
                payload["tag_type"] = tt
                # 回读判据：同地址同类型同 data 的标签出现在 get_tags_at 里
                payload["read_back_ok"] = any(
                    str(t.data) == data and tt in str(t.type) for t in back)
                payload["tag_count"] = len(back)
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
                payload["added"] = False
        elif op == "func-list":
            # Function 命名空间（与 data tag 互不相见）
            func = _resolve(bv, target)
            if func is None:
                payload["error"] = "target not found"
                return payload
            try:
                for t in list(func.tags)[:200]:
                    rows.append({"type": str(t.type), "data": str(t.data),
                                 "auto": bool(t.auto)})
                payload["func_tags"] = rows
                payload["tag_count"] = len(rows)
                payload["namespace"] = "function"
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
                return payload
        elif op == "func-add":
            func = _resolve(bv, target)
            if func is None:
                payload["error"] = "target not found"
                return payload
            tt = str(args.get("text") or "").strip()
            if not tt:
                tt = avail[0] if avail else "Bookmark"
                payload["type_chosen"] = "default-first-available"
            data = str(args.get("name") or "bncli")
            try:
                func.add_tag(tt, data, True)
                back = list(func.tags)
                payload["added"] = True
                payload["tag_type"] = tt
                payload["read_back_ok"] = any(str(t.data) == data
                                              for t in back)
                payload["tag_count"] = len(back)
                payload["namespace"] = "function"
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
                payload["added"] = False
        else:
            payload["error"] = "未知 action: %s" % op
            return payload
        payload["ok"] = True
        return payload'''

o = OLD.replace("\n", nl); n = NEW.replace("\n", nl)
if o not in s:
    print("!! MISS tags block"); sys.exit(1)
s = s.replace(o, n, 1)
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK tags rewritten")
