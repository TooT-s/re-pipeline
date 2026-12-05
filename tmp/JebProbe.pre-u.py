# -*- coding: utf-8 -*-
"""
JEB headless 统一探测脚本 —— 由 ops/jeb-batch.py 调用。

协议要求（ScriptRunner 源码行 44）：
  文件名 = 类名，ScriptRunner 从模块里取同名类调 run(ctx)。
  所以本文件叫 JebProbe.py，类就叫 JebProbe。

参数全部走环境变量（Jython 2.7 读 sys.argv 不可靠，且 ScriptRunner 会
把参数塞进 getArguments() 而不是 sys.argv）：
  JEB_OUT     必填，结果 JSON 落盘路径（原生 Windows 路径！）
  JEB_VERB    必填，info / units / classes / decompile / strings
  JEB_BINARY  必填，目标文件路径（原生 Windows 路径）
  JEB_TARGET  decompile 用，类全名
  JEB_FILTER  可选，正则
  JEB_LIMIT   可选，条数上限（0 = 不限）
  JEB_MINLEN  可选，strings 最短长度
"""
import json
import re as _re
import traceback
from java.lang import System
from java.io import File
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.units.code import DecompilationContext
from com.pnfsoftware.jeb.core.units import IInteractiveUnit
from com.pnfsoftware.jeb.core.units.code import ICodeUnit
from com.pnfsoftware.jeb.core.units.code import DecompilationOptions
try:
    from com.pnfsoftware.jeb.core.units.code.android import DexBulkItemRenamer
except Exception:
    DexBulkItemRenamer = None
try:
    from com.pnfsoftware.jeb.core.input import FileInput
except Exception:
    FileInput = None
try:
    from com.pnfsoftware.jeb.core.units.code.android import IDexDecompilerUnit
except Exception:
    IDexDecompilerUnit = None
try:
    from com.pnfsoftware.jeb.core.units.code.android import IApkUnit
except Exception:
    IApkUnit = None
try:
    from java.nio import ByteBuffer
except Exception:
    ByteBuffer = None
try:
    from java.util import Base64
except Exception:
    Base64 = None
import sys as _jsys
import sys as _sys
from com.pnfsoftware.jeb.core.actions import (
    ActionContext, Actions, ActionRenameData, ActionCommentData,
    ActionXrefsData, ActionCreatePackageData, ActionMoveToPackageData,
    ActionSetTypeData, ActionTypeHierarchyData, ActionOverridesData)


def _ascii_only(v):
    """只输出 ASCII 安全文本。

    Jython 2 实测坑：Java 异常/对象带中文时，`str(obj)` 直接抛
    UnicodeDecodeError('ascii' codec can't decode byte 0xe6)。一旦这个
    异常汿入错误处理路径，整个 verb 就只剩一条无意义的 decode 错误。
    所以这里先把字符串里非 ASCII 的字符全部转成 `?`。
    """
    try:
        s = v
        if not isinstance(s, (str, unicode)):
            s = str(s)
        if isinstance(s, unicode):
            s = s.encode("ascii", "replace")
        else:
            try:
                s.decode("ascii")
            except Exception:
                s = s.decode("utf-8", "replace").encode("ascii", "replace")
        return s
    except Exception:
        return "<binary>"


def _safe(v):
    try:
        return _ascii_only(v)
    except Exception:
        return "<unprintable>"


def _errstr(exc):
    """把异常变成 ASCII 安全的一行描述，绝不因为翻译消息再炸一次。"""
    name = "?"
    try:
        name = exc.__class__.__name__
    except Exception:
        pass
    msg = ""
    try:
        raw = exc.args[0] if exc.args else ""
        msg = _ascii_only(raw)
    except Exception:
        msg = ""
    if not msg:
        return name
    return name + ": " + msg[:300]


def _fqn_from_sig(sig):
    """`Lcom/anon/dgsx/MainActivity;` -> `com.anon.dgsx.MainActivity`。"""
    s = _safe(sig).strip()
    if s.startswith("L") and s.endswith(";"):
        s = s[1:-1]
    return s.replace("/", ".")


def _has_attr(o, a):
    try:
        return hasattr(o, a)
    except Exception:
        return False


def _item_kind(cu, item):
    """判定 item 是 class / package / method / field。

    用途：JEB 的 MOVE_TO_PACKAGE 只对 class 与 package 生效（实测
    getItemActions()），需要能把"为什么 execute=False"说清楚。
    """
    try:
        from com.pnfsoftware.jeb.core.units.code import (
            ICodeClass, ICodePackage, ICodeMethod, ICodeField)
    except Exception:
        return "unknown"
    for name, cls in (("class", ICodeClass), ("package", ICodePackage),
                      ("method", ICodeMethod), ("field", ICodeField)):
        try:
            if isinstance(item, cls):
                return name
        except Exception:
            continue
    return "unknown"


def _pkg_exists(cu, fqname):
    """目标包是否存在于当前 live artifact。write 前必须先问。"""
    try:
        return cu.getPackage(fqname) is not None
    except Exception:
        return False


def _ensure_package(cu, fqname):
    """建包；返回 prepare/execute 两个布尔。

    必须在 MOVE_TO_PACKAGE 之前于同一进程内建——JEB 的 live artifact
    是每次 processArtifact 重建的，跨进程不保留上一进程建的包。
    """
    rec = {"fqname": fqname}
    try:
        from com.pnfsoftware.jeb.core.actions import ActionCreatePackageData
        ad = ActionCreatePackageData()
        ad.setFqname(fqname)
        cs = cu.getClasses()
        anchor = cs[0].getItemId() if len(cs) else 0
        ac = ActionContext(cu, Actions.CREATE_PACKAGE, anchor, "L%s;" % fqname)
        rec["prepare"] = bool(cu.prepareExecution(ac, ad))
        rec["execute"] = (bool(cu.executeAction(ac, ad))
                          if rec["prepare"] else False)
    except Exception as e:
        rec["error"] = _errstr(e)
    return rec


def _pkg_of_class(cu, sig):
    """回读某 class 当前所属包全名，用于验证 move 真的生效。"""
    try:
        for p in cu.getPackages():
            try:
                if p.getCodeItem(sig[:sig.find(";") + 1]) is not None:
                    return _safe(p.getName())
            except Exception:
                continue
        c = cu.getClass(sig) if hasattr(cu, "getClass") else None
        if c is not None:
            return _safe(c.getPackage().getName())
    except Exception:
        pass
    return None


def _class_fqn(c):
    """dex 类的全限定名。getName() 只给简单名，全名在 getSignature() 里。"""
    try:
        return _fqn_from_sig(c.getSignature())
    except Exception:
        return _safe(c.getName())


def _unit_brief(u):
    d = {}
    for k in ("getName", "getFormatType"):
        try:
            d[k] = _safe(getattr(u, k)())
        except Exception:
            pass
    for k in ("debuggable", "applicationName"):
        try:
            d[k] = _safe(getattr(u, k))
        except Exception:
            pass
    try:
        d["has_dex"] = u.dex is not None
    except Exception:
        d["has_dex"] = False
    return d


# ── unit 树导航 ────────────────────────────────────────────────────────
# 关键事实(2026-12-04 实测)：la.getUnits() 只给 APK 容器 unit，真正的
# ICodeUnit(dex, 9624 类/56256 方法) 是它的子节点。所有代码面动词都必须
# 下钻到 ICodeUnit，否则 getMethods 之类根本不存在。
def _find_code_unit(u, depth=0):
    """在 unit 树里下钻找 ICodeUnit(dex)。"""
    if depth > 4:
        return None
    try:
        if isinstance(u, ICodeUnit):
            return u
    except Exception:
        pass
    try:
        kids = u.getChildren()
    except Exception:
        return None
    if not kids:
        return None
    for i in range(len(kids)):
        r = _find_code_unit(kids[i], depth + 1)
        if r is not None:
            return r
    return None


def _find_apk_unit(u, depth=0):
    """找带 permissions/activities 的 APK 容器 unit。"""
    if depth > 3:
        return None
    if _has_attr(u, "permissions") or _has_attr(u, "activities"):
        return u
    try:
        kids = u.getChildren()
    except Exception:
        return None
    if not kids:
        return None
    for i in range(len(kids)):
        r = _find_apk_unit(kids[i], depth + 1)
        if r is not None:
            return r
    return None


def _all_units(units, depth=0):
    """展平整棵 unit 树（资源、清单、dex 全要）。"""
    out = []
    if depth > 4:
        return out
    for i in range(len(units)):
        u = units[i]
        out.append(u)
        try:
            kids = u.getChildren()
        except Exception:
            kids = None
        if kids:
            out.extend(_all_units(kids, depth + 1))
        if len(out) > 4000:
            break
    return out


def _do_action(cu, action_id, item_id, address, data):
    """执行一个 IInteractiveUnit 动作，返回 (prepare, execute)。"""
    ac = ActionContext(cu, action_id, item_id, address)
    prep = bool(cu.prepareExecution(ac, data))
    exe = bool(cu.executeAction(ac, data)) if prep else False
    return prep, exe


def _resolve_item(cu, target):
    """按地址/签名/名字找 ICodeItem，返回 (item, addr, err)。

    JEB 的地址就是签名本身(`Lpkg/Cls;->m(I)V`)，所以先精确匹配，
    再退化到签名前缀匹配，最后按简单名扫。
    """
    t = (target or "").strip()
    if not t:
        return (None, None, "target 为空")
    try:
        it = cu.getCodeItemByAddress(t)
        if it is not None:
            return (it, t, None)
    except Exception:
        pass
    # 方法表里扫
    try:
        ms = cu.getMethods()
        for i in range(len(ms)):
            m = ms[i]
            try:
                sig = _safe(m.getSignature())
            except Exception:
                continue
            if sig == t or sig.startswith(t):
                return (m, sig, None)
    except Exception as e:
        return (None, None, "getMethods: " + _safe(e)[:120])
    # 类表里扫
    try:
        cs = cu.getClasses()
        for i in range(len(cs)):
            c = cs[i]
            try:
                sig = _safe(c.getSignature())
                nm = _class_fqn(c)
            except Exception:
                continue
            if sig == t or nm == t or sig.startswith(t):
                return (c, sig, None)
    except Exception as e:
        return (None, None, "getClasses: " + _safe(e)[:120])
    # 字段
    try:
        fs = cu.getFields()
        for i in range(len(fs)):
            fld = fs[i]
            try:
                sig = _safe(fld.getSignature())
            except Exception:
                continue
            if sig == t or sig.startswith(t):
                return (fld, sig, None)
    except Exception:
        pass
    # 最后：简单名
    try:
        ms = cu.getMethods()
        for i in range(len(ms)):
            m = ms[i]
            try:
                if _safe(m.getName()) == t:
                    return (m, _safe(m.getSignature()), None)
            except Exception:
                continue
    except Exception:
        pass
    return (None, None, "未找到: " + t)


class JebProbe(IScript):
    def run(self, ctx):
        out_path = System.getenv("JEB_OUT")
        verb = System.getenv("JEB_VERB") or "info"
        binary = System.getenv("JEB_BINARY") or ""
        target = System.getenv("JEB_TARGET") or ""
        flt = System.getenv("JEB_FILTER") or ""
        limit = int(System.getenv("JEB_LIMIT") or 0)
        minlen = int(System.getenv("JEB_MINLEN") or 4)
        rx = _re.compile(flt) if flt else None

        p = {"verb": verb}
        try:
            eng = ctx.getEnginesContext()
            proj = eng.loadProject(binary)
            proj.processArtifact(File(binary))
            p["artifact_count"] = proj.getArtifactCount()
            la = proj.getLiveArtifact(0)
            units = la.getUnits()
            p["unit_count"] = len(units)

            if verb == "info":
                p["units"] = [_unit_brief(units[i]) for i in range(len(units))]

            elif verb == "units":
                p["units"] = [_unit_brief(units[i]) for i in range(len(units))]

            elif verb == "classes":
                dex_units = []
                total = 0
                all_names = []
                for i in range(len(units)):
                    u = units[i]
                    try:
                        d = u.dex
                    except Exception:
                        d = None
                    if d is None:
                        continue
                    try:
                        ms = d.getMethods()
                        n = len(ms) if ms is not None else 0
                    except Exception as e:
                        n = -1
                        p.setdefault("unit_errors", []).append(_safe(u.getName()) + ": " + _safe(e)[:120])
                    total += (n if n > 0 else 0)
                    dex_units.append({"unit": _safe(u.getName()), "method_count": n})
                    try:
                        cls = d.getClasses()
                        for j in range(len(cls)):
                            nm = _class_fqn(cls[j])
                            if rx is None or rx.search(nm):
                                all_names.append(nm)
                            if limit and len(all_names) >= limit:
                                break
                    except Exception as e:
                        p.setdefault("unit_errors", []).append("classes: " + _safe(e)[:120])
                    if limit and len(all_names) >= limit:
                        break
                p["dex_units"] = dex_units
                p["method_total"] = total
                p["classes"] = all_names
                p["class_count"] = len(all_names)

            elif verb == "decompile":
                du = None
                for i in range(len(units)):
                    try:
                        if units[i].dex is not None:
                            du = units[i]
                            break
                    except Exception:
                        pass
                if du is None:
                    raise ValueError("no dex unit found")
                dex = du.dex
                dc = dex.getDecompiler()
                # 先按全限定名找签名
                want = target.replace("/", ".").strip()
                sig = None
                allc = dex.getClasses()
                for i in range(len(allc)):
                    if _class_fqn(allc[i]) == want:
                        sig = _safe(allc[i].getSignature())
                        p["found_class"] = want
                        p["index"] = i
                        break
                if sig is None:
                    raise ValueError("class not found: " + target)
                p["signature"] = sig
                p["can_decompile"] = bool(dc.canDecompile(sig))
                p["output_type"] = _safe(dc.getOutputType())
                cctx = DecompilationContext()
                ok = bool(dc.decompileClass(sig, cctx))
                p["decompile_ret"] = ok
                p["has_errors"] = bool(cctx.hasErrors())
                if p["has_errors"]:
                    p["errors"] = dict(cctx.getErrorMap())
                txt = dc.getDecompiledClassText(sig)
                if txt:
                    t = _safe(txt)
                    p["source"] = t
                    p["source_lines"] = len(t.splitlines())
                    p["source_chars"] = len(t)
                else:
                    p["source"] = ""
                # 方法清单
                ms = None
                for i in range(len(allc)):
                    if _class_fqn(allc[i]) == want:
                        ms = allc[i].getMethods()
                        break
                if ms:
                    p["method_count"] = len(ms)
                    p["methods"] = [_safe(ms[i].getName()) for i in range(len(ms))]
                else:
                    p["method_count"] = 0

            elif verb == "strings":
                hits = []
                scanned = 0
                for i in range(len(units)):
                    try:
                        d = units[i].dex
                    except Exception:
                        continue
                    if d is None:
                        continue
                    try:
                        total = d.getStringCount()
                        p["string_total"] = total
                        lst = d.getStrings()
                        n = len(lst) if lst is not None else 0
                        for j in range(n):
                            scanned += 1
                            try:
                                v = _safe(lst[j].getValue())
                            except Exception:
                                v = _safe(lst[j])
                            if len(v) < minlen:
                                continue
                            if rx is not None and not rx.search(v):
                                continue
                            hits.append(v)
                            if limit and len(hits) >= limit:
                                break
                    except Exception as e:
                        p.setdefault("string_errors", []).append(_safe(e)[:150])
                    if limit and len(hits) >= limit:
                        break
                p["scanned"] = scanned
                p["count"] = len(hits)
                p["strings"] = hits

            elif verb == "manifest":
                # IApkUnit 的清单面（MCP 探测不到）：权限/组件/主 activity
                au = None
                for i in range(len(units)):
                    try:
                        if _has_attr(units[i], "permissions") or _has_attr(units[i], "activities"):
                            au = units[i]
                            break
                    except Exception:
                        pass
                if au is None:
                    raise ValueError("no apk unit found")
                for attr, key in (("getPackageName", "package"),
                                  ("getApplicationName", "application"),
                                  ("getMainActivity", "main_activity"),
                                  ("getPermissions", "permissions"),
                                  ("getActivities", "activities"),
                                  ("getServices", "services"),
                                  ("getReceivers", "receivers"),
                                  ("getProviders", "providers")):
                    try:
                        v = getattr(au, attr)()
                        if hasattr(v, "__len__") and not isinstance(v, (str, unicode)):
                            p[key] = [_safe(x) for x in v]
                        else:
                            p[key] = _safe(v)
                    except Exception as e:
                        p[key + "_err"] = _safe(e)[:120]

            elif verb in ("input", "save"):
                # ── 项目级：不需要下钻到 code unit ──
                if verb == "input":
                    inp = None
                    for _ui in range(len(units)):
                        try:
                            _cand = units[_ui].getInput()
                        except Exception:
                            _cand = None
                        if _cand is not None:
                            inp = _cand
                            p["input_unit"] = _safe(units[_ui].getName())
                            break
                    if inp is None:
                        raise ValueError("unit 没有 input（不是实体数据支撑的 unit）")
                    off = int(flt) if (flt and flt.isdigit()) else 0
                    cap = int(limit) if limit else 256
                    if cap > 10240:
                        cap = 10240
                    ch = inp.getChannel()
                    try:
                        ch.position(off)
                        buf = ByteBuffer.allocate(cap)
                        n = ch.read(buf)
                        n = 0 if n < 0 else n
                        raw_bytes = buf.array()[:n]
                        hx = "".join("%02x" % (b & 255) for b in raw_bytes)
                        p["offset"] = off
                        p["decoded_size"] = int(n)
                        p["end_offset"] = off + int(n)
                        p["hex"] = hx
                        p["bytes_preview"] = _ascii_only(
                            "".join(chr(b) if 32 <= (b & 255) < 127 else "."
                                    for b in raw_bytes))
                    finally:
                        try:
                            ch.close()
                        except Exception:
                            pass
                else:  # save
                    key = None
                    try:
                        key = proj.getKey()
                    except Exception:
                        key = None
                    p["project_key"] = _safe(key)
                    engctx = _jsys.modules.get("__main__")
                    saved = None
                    try:
                        ec = ctx.getEnginesContext()
                        saved = ec.saveProject(key)
                        p["save_return"] = _safe(saved)
                    except Exception as exc:
                        p["save_error"] = _errstr(exc)
                        raise
                p["ok"] = True

            elif verb in ("xrefs", "comments", "set-comment", "rename",
                          "hierarchy", "fields", "types", "packages",
                          "disasm", "method-info", "overrides",
                          "create-package", "move-to-package",
                          "add-dex", "bulk-auto-rename", "rename-pseudo-vars",
                          "decompiler-events", "unpack", "analysis"):
                # ── 代码面：全部要下钻到 ICodeUnit ──
                cu = None
                for i in range(len(units)):
                    cu = _find_code_unit(units[i])
                    if cu is not None:
                        break
                if cu is None:
                    raise ValueError("no ICodeUnit found (只支持 dex/DEX 类目标)")
                p["code_unit"] = _safe(cu.getFormatType())
                p["code_unit_name"] = _safe(cu.getName())
                p["comment_manager"] = _safe(cu.getCommentManager().__class__.getName())

                if verb == "packages":
                    pkgs = cu.getPackages()
                    names = []
                    for i in range(len(pkgs)):
                        try:
                            names.append(_safe(pkgs[i].getName()))
                        except Exception:
                            pass
                        if limit and len(names) >= limit:
                            break
                    p["count"] = len(names)
                    p["packages"] = names

                elif verb == "fields":
                    fs = cu.getFields()
                    rows = []
                    for i in range(len(fs)):
                        try:
                            nm = _safe(fs[i].getSignature())
                        except Exception:
                            nm = _safe(fs[i])
                        if rx is not None and not rx.search(nm):
                            continue
                        rows.append(nm)
                        if limit and len(rows) >= limit:
                            break
                    p["count"] = len(rows)
                    p["fields"] = rows

                elif verb == "types":
                    ts = cu.getTypes()
                    rows = []
                    for i in range(len(ts)):
                        try:
                            nm = _safe(ts[i].getName())
                        except Exception:
                            nm = _safe(ts[i])
                        if rx is not None and not rx.search(nm):
                            continue
                        rows.append(nm)
                        if limit and len(rows) >= limit:
                            break
                    p["count"] = len(rows)
                    p["types"] = rows

                elif verb == "comments":
                    cm = cu.getCommentManager()
                    rows = []
                    try:
                        m = cm.getComments()
                        for k in m.keySet().toArray():
                            try:
                                c = m.get(k)
                                txt = _safe(c.getText()) if _has_attr(c, "getText") else _safe(c)
                            except Exception:
                                txt = ""
                            rows.append({"address": _safe(k), "comment": txt})
                            if limit and len(rows) >= limit:
                                break
                    except Exception as e:
                        p["comments_err"] = _safe(e)[:160]
                    p["count"] = len(rows)
                    p["comments"] = rows

                else:
                    # create-package 不需要 target（它凭空建包）
                    if verb == "create-package":
                        pkg = flt if flt else ""
                        if not pkg:
                            raise ValueError("create-package 需要 --filter <包全名>")
                        ad = ActionCreatePackageData()
                        ad.setFqname(pkg)
                        prep, exe = _do_action(cu, Actions.CREATE_PACKAGE, 0, "", ad)
                        p["prepare"] = prep
                        p["execute"] = exe
                        p["package"] = pkg
                        rb = None
                        try:
                            rb = cu.getPackage(pkg)
                        except Exception:
                            pass
                        p["read_back"] = _safe(rb)
                        p["ok"] = True
                        try:
                            fh = open(out_path, "w")
                            fh.write(json.dumps(p, indent=2, default=str))
                            fh.close()
                        except Exception:
                            pass
                        return

                    # ── 不需要 target 的动词（cu 层面）──
                    if verb == "add-dex":
                        if FileInput is None:
                            raise ValueError("FileInput 不可用")
                        if not flt:
                            raise ValueError("add-dex 需要 --filter <要并入的 dex 文件路径>")
                        if not File(flt).isFile():
                            raise ValueError("dex 文件不存在: %s" % flt)
                        p["add_dex_path"] = flt
                        try:
                            p["strings_before"] = int(cu.getStringCount())
                        except Exception:
                            p["strings_before"] = None
                        cu.addDex(FileInput(File(flt).getAbsolutePath()))
                        try:
                            p["strings_after"] = int(cu.getStringCount())
                        except Exception:
                            p["strings_after"] = None
                        p["merged"] = True
                        p["ok"] = True

                    elif verb == "bulk-auto-rename":
                        if DexBulkItemRenamer is None:
                            raise ValueError("DexBulkItemRenamer 不可用")
                        try:
                            cls_before = len(cu.getClasses())
                        except Exception:
                            cls_before = None
                        ren = DexBulkItemRenamer(cu, 7, 20, None)
                        okr = ren.process(False, True)
                        p["process_ok"] = bool(okr)
                        p["count_of_renames"] = int(ren.getCountOfRenames())
                        p["classes_before"] = cls_before
                        try:
                            p["classes_after"] = len(cu.getClasses())
                        except Exception:
                            p["classes_after"] = None
                        p["ok"] = True
                        if not okr:
                            raise ValueError("bulk rename 返回 False")

                    elif verb == "decompiler-events":
                        dec = _get_decompiler(cu)
                        if dec is None:
                            raise ValueError("没有可用的 decompiler")
                        p["decompiler_class"] = _cls(dec)
                        evs = dec.getGlobalDecompilationEvents() or []
                        out = []
                        for i in range(len(evs)):
                            try:
                                e = evs[i]
                                out.append({
                                    "type": _safe(e.getType().toString()),
                                    "text": _ascii_only(e.format(False, False))[:400],
                                    "address": _safe(e.getAddress()),
                                })
                            except Exception:
                                pass
                            if limit and len(out) >= limit:
                                break
                        p["count"] = len(out)
                        p["events"] = out
                        p["ok"] = True

                    elif verb == "analysis":
                        dec = _get_decompiler(cu)
                        if dec is None:
                            raise ValueError("没有可用的 decompiler")
                        dctx = DecompilationContext(
                            DecompilationOptions.Builder.newInstance()
                            .flags(315).build())
                        try:
                            p["events_before"] = len(
                                dec.getGlobalDecompilationEvents() or [])
                        except Exception:
                            p["events_before"] = 0
                        okr = dec.decompileAllMethods(dctx)
                        p["decompile_all_ok"] = bool(okr)
                        try:
                            p["events_after"] = len(
                                dec.getGlobalDecompilationEvents() or [])
                        except Exception:
                            p["events_after"] = 0
                        p["ok"] = True

                    elif verb == "unpack":
                        apk = None
                        for i in range(len(units)):
                            if _has_attr(units[i], "createGenericUnpacker"):
                                apk = units[i]
                                break
                        if apk is None:
                            raise ValueError("目标不是 IApkUnit（无 createGenericUnpacker）")
                        p["apk_unit"] = _cls(apk)
                        up = apk.createGenericUnpacker()
                        up.setAllowExternalPlugins(True)
                        up.setIntegrateRecoveredDexFiles(True)
                        up.setUseRecoveredSoFiles(True)
                        up.setAttemptResourcesRecovery(True, True)
                        if limit:
                            up.setMaxExecutionTime(int(limit) * 1000)
                        p["before"] = _unpack_counts(up)
                        try:
                            okr = up.attemptUnpack()
                            p["attempt_unpack"] = bool(okr)
                        except:
                            # Java Error 不是 Python Exception 子类（本项实测踩到）
                            _et, _ev, _ = _sys.exc_info()
                            p["attempt_unpack"] = False
                            p["unpack_error"] = _errstr(_ev)[:400]
                            p["unpack_error_type"] = _safe(
                                _et.__name__ if _et else "?")
                        finally:
                            try:
                                up.teardown()
                            except:
                                pass
                        p["after"] = _unpack_counts(up)
                        p["ok"] = True

                    if p.get("ok"):
                        try:
                            fh = open(out_path, "w")
                            fh.write(json.dumps(p, indent=2, default=str))
                            fh.close()
                        except Exception:
                            pass
                        return

                    # 其余都要 target
                    item, addr, err = _resolve_item(cu, target)
                    if item is None:
                        raise ValueError(err or "target 未解析")
                    p["target_address"] = addr
                    try:
                        p["target_name"] = _safe(item.getName())
                        p["target_signature"] = _safe(item.getSignature())
                        p["target_item_id"] = item.getItemId()
                        p["target_index"] = item.getIndex()
                    except Exception:
                        pass

                    if verb == "xrefs":
                        ad = ActionXrefsData()
                        ad.setTarget(addr)
                        ad.setHintMaxResults(limit if limit else 200)
                        prep, exe = _do_action(cu, Actions.QUERY_XREFS,
                                               item.getItemId(), addr, ad)
                        addrs = list(ad.getAddresses() or [])
                        p["prepare"] = prep
                        p["execute"] = exe
                        p["count"] = len(addrs)
                        p["xrefs"] = [_safe(a) for a in addrs]

                    elif verb == "set-comment":
                        # JEB_FILTER 承载注释文本（复用已有环境变量，不加新通道）
                        text = flt if flt else ""
                        ad = ActionCommentData()
                        ad.setNewComment(text)
                        prep, exe = _do_action(cu, Actions.COMMENT,
                                               item.getItemId(), addr, ad)
                        cm = cu.getCommentManager()
                        got = None
                        for meth in ("getComment", "getFullComment"):
                            try:
                                got = _safe(getattr(cm, meth)(addr))
                                break
                            except Exception:
                                pass
                        p["prepare"] = prep
                        p["execute"] = exe
                        p["new_comment"] = text
                        p["read_back"] = got

                    elif verb == "rename":
                        # JEB_FILTER 承载新名
                        newname = flt if flt else ""
                        if not newname:
                            raise ValueError("rename 需要 --filter <新名>")
                        orig = _safe(item.getName())
                        ad = ActionRenameData()
                        ad.setOriginalName(orig)
                        ad.setCurrentName(orig)
                        ad.setNewName(newname)
                        ad.setBypassNameChecks(True)
                        prep, exe = _do_action(cu, Actions.RENAME,
                                               item.getItemId(), addr, ad)
                        p["prepare"] = prep
                        p["execute"] = exe
                        p["old_name"] = orig
                        p["new_name"] = newname
                        p["read_back"] = _safe(item.getName())

                    elif verb == "hierarchy":
                        ad = ActionTypeHierarchyData()
                        prep, exe = _do_action(cu, Actions.QUERY_TYPE_HIER,
                                               item.getItemId(), addr, ad)
                        p["prepare"] = prep
                        p["execute"] = exe
                        for attr, key in (("getSuperclasses", "superclasses"),
                                          ("getSubclasses", "subclasses"),
                                          ("getImplementingClasses", "implementing"),
                                          ("getInterfaces", "interfaces")):
                            try:
                                v = getattr(ad, attr)()
                                p[key] = [_safe(x) for x in v] if v else []
                            except Exception:
                                pass

                    elif verb == "overrides":
                        ad = ActionOverridesData()
                        prep, exe = _do_action(cu, Actions.QUERY_OVERRIDES,
                                               item.getItemId(), addr, ad)
                        p["prepare"] = prep
                        p["execute"] = exe
                        for attr, key in (("getOverrides", "overrides"),
                                          ("getImplementations", "implementations"),
                                          ("getOverriders", "overriders")):
                            try:
                                v = getattr(ad, attr)()
                                p[key] = [_safe(x) for x in v] if v else []
                            except Exception:
                                pass

                    elif verb == "disasm":
                        # 单条方法的反汇编片段，不给 40MB 全量
                        try:
                            ins = item.getInstructions()
                            rows = []
                            n = len(ins) if ins is not None else 0
                            for i in range(n):
                                if limit and i >= limit:
                                    break
                                try:
                                    rows.append(_safe(ins[i].toString()))
                                except Exception:
                                    rows.append(_safe(ins[i]))
                            p["instruction_count"] = n
                            p["instructions"] = rows
                        except Exception as e:
                            p["disasm_err"] = _safe(e)[:160]

                    elif verb == "method-info":
                        try:
                            p["is_internal"] = bool(item.isInternal())
                        except Exception:
                            pass
                        try:
                            p["generic_flags"] = item.getGenericFlags()
                        except Exception:
                            pass
                        for attr, key in (("getReturnType", "return_type"),
                                          ("getParameterTypes", "parameter_types"),
                                          ("getClassType", "class_type"),
                                          ("getFieldType", "field_type")):
                            try:
                                v = getattr(item, attr)()
                                if v is None:
                                    continue
                                if hasattr(v, "__len__") and not isinstance(v, (str, unicode)):
                                    p[key] = [_safe(x) for x in v]
                                else:
                                    p[key] = _safe(v)
                            except Exception:
                                pass

                    elif verb == "create-package":
                        # 已在上方单独处理（不需要 target）
                        pass

                    elif verb == "move-to-package":
                        # JEB_TARGET 是要移动的项（只有 class / package 支持），
                        # JEB_FILTER 是目标包全名。
                        # 两个实测决定：
                        #  1) 绝不能调 setCurrentPackageFqname —— 一旦设值，
                        #     prepare=true 但 execute 恒为 false（穷举验证）。
                        #  2) 目标包必须在本脚本内存在：每个 JEB 进程都
                        #     processArtifact 重建 live artifact，上一个进程
                        #     建的包不会留下来。所以先 ensure 再 move。
                        dst = flt if flt else ""
                        if not dst:
                            raise ValueError("move-to-package 需要 --filter <目标包全名>")
                        p["dst_package"] = dst
                        p["pkg_existed"] = _pkg_exists(cu, dst)
                        if not p["pkg_existed"]:
                            p["pkg_create"] = _ensure_package(cu, dst)
                        ad = ActionMoveToPackageData()
                        ad.setDstPackageFqname(dst)
                        prep, exe = _do_action(cu, Actions.MOVE_TO_PACKAGE,
                                               item.getItemId(), addr, ad)
                        p["prepare"] = prep
                        p["execute"] = exe
                        p["item_kind"] = _item_kind(cu, item)
                        if exe:
                            p["read_back"] = _pkg_of_class(cu, addr)
                        else:
                            p["hint"] = (
                                "execute=False：只有 class/package 支持 MoveToPackage "
                                "（field/method 不支持）。当前 item_kind=%s"
                                % p["item_kind"])


            p["ok"] = True
        except Exception as exc:
            p["ok"] = False
            p["error"] = _errstr(exc)
            p["error_type"] = exc.__class__.__name__
            try:
                p["traceback"] = _ascii_only(traceback.format_exc())[-1800:]
            except Exception:
                pass

        try:
            fh = open(out_path, "w")
            fh.write(json.dumps(p, indent=2, default=str))
            fh.close()
        except Exception:
            pass


def _cls(o):
    """防御式取类名：getClass().getName() 在部分 IUnit 上会抛 TypeError。"""
    for p0, p1 in (("getClass", "getName"), ("getClass", "getCanonicalName")):
        try:
            return _safe(getattr(getattr(o, p0)(), p1)())
        except Exception:
            pass
    try:
        return _safe(type(o).__name__)
    except Exception:
        pass
    return "<unknown-class>"


def _get_decompiler(cu):
    """ICodeUnit -> IDecompilerUnit（DEX 反编译器）。"""
    for m in ("getDecompiler", "getDecompilerUnit"):
        try:
            if hasattr(cu, m):
                d = getattr(cu, m)()
                if d is not None:
                    return d
        except Exception:
            pass
    return None


def _unpack_counts(up):
    """IGenericUnpacker 的 recovered 计数。"""
    out = {}
    for m in ("getRecoveredDexHashes", "getRecoveredSoHashes",
              "getRecoveredArscHashes", "getRecoveredAssetHashes"):
        try:
            out[m.replace("getRecovered", "").replace("Hashes", "").lower()] = \
                len(getattr(up, m)() or [])
        except Exception:
            out[m] = None
    return out
