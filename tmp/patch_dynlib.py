# -*- coding: utf-8 -*-
"""给 JebProbe.py 加 find-dynamic-library 动词。

官方 MCP 语义（jeb/doc/apidoc_md 实测）：
  FindDynamicLibraryArguments: unit_path (String), library_name (String)
  FindDynamicLibraryResult:    unit_path (String)
即：在 APK 的 native 库树里按名字定位目标 ELF unit，回它的完整 unit path。
"""
import io
import os

P = r"ops\jebdriver\JebProbe.py"
s = io.open(P, encoding="utf-8").read()
orig_len = len(s)

# ── 1) 辅助函数：unit path + native 库枚举 ─────────────────────────────
HELPERS = u'''

# ── native 库定位（对齐官方 MCP find_dynamic_library）──────────────────
# 官方签名（jeb\\doc\\apidoc_md\\com.pnfsoftware.jeb.client.mcp.schemas.
# FindDynamicLibraryArguments.md）：unit_path + library_name -> unit_path。
# 语义 = 在 APK 的 native 库树里按名字定位 ELF unit 并回完整 unit path。
def _unit_path(u):
    """unit 的完整路径（artifact > unit > ... > unit）。"""
    try:
        from com.pnfsoftware.jeb.core.units import UnitUtil
        return _safe(UnitUtil.buildFullyQualifiedUnitPath(u))
    except Exception:
        pass
    # 退路：手工拼父链
    parts = []
    cur = u
    for _ in range(8):
        if cur is None:
            break
        try:
            parts.append(_safe(cur.getName()))
        except Exception:
            break
        try:
            cur = cur.getParent()
        except Exception:
            break
    parts.reverse()
    return " > ".join([x for x in parts if x])


def _native_lib_rows(apk_unit):
    """枚举 APK 里的 native 库，返回 [{name, unit_path, arch, elf, mapping, bad, ...}]。

    IApkUnit.getLibraries() -> IUnit（库文件夹 unit，其 children 才是 INativeLibrary）
    INativeLibrary: getElfUnit / getMappingAddress / isBad
    """
    rows = []
    libs = None
    try:
        libs = apk_unit.getLibraries()
    except Exception as e:
        return rows, "getLibraries: " + _safe(e)[:160]
    if libs is None:
        return rows, "getLibraries() 返回 None（APK 无 native 库）"

    # 库文件夹下的每个 child 是一个 INativeLibrary（也可能再嵌一层）
    cands = []
    try:
        kids = libs.getChildren()
    except Exception as e:
        return rows, "libraries.getChildren: " + _safe(e)[:160]
    if kids:
        for i in range(len(kids)):
            cands.append(kids[i])
            try:
                grand = kids[i].getChildren()
            except Exception:
                grand = None
            if grand:
                for j in range(len(grand)):
                    cands.append(grand[j])
    else:
        cands.append(libs)

    for k in range(len(cands)):
        cu = cands[k]
        row = {}
        try:
            row["name"] = _safe(cu.getName())
        except Exception as e:
            row["name_err"] = _safe(e)[:120]
            continue
        try:
            row["real_name"] = _safe(cu.getRealName())
        except Exception:
            pass
        # INativeLibrary 面
        try:
            row["bad"] = bool(cu.isBad())
        except Exception:
            pass
        try:
            row["mapping_address"] = int(cu.getMappingAddress())
        except Exception:
            pass
        elf = None
        try:
            elf = cu.getElfUnit()
        except Exception:
            elf = None
        if elf is None:
            # 有的版本 child 本身就是 IELFUnit
            try:
                if hasattr(cu, "getSectionEntries"):
                    elf = cu
            except Exception:
                pass
        if elf is not None:
            row["is_elf"] = True
            try:
                row["elf64"] = bool(elf.isELF64())
            except Exception:
                pass
            try:
                hdr = elf.getHeader()
                row["machine"] = _safe(hdr.getMachine())
            except Exception:
                pass
            try:
                secs = elf.getSectionEntries()
                row["section_count"] = len(secs) if secs is not None else 0
            except Exception:
                pass
        else:
            row["is_elf"] = False
        try:
            row["unit_path"] = _unit_path(elf if elf is not None else cu)
        except Exception as e:
            row["unit_path_err"] = _safe(e)[:120]
        rows.append(row)
    return rows, None


def _apk_unit_of(units):
    """找 IApkUnit（有 permissions/activities 的那个）。"""
    for i in range(len(units)):
        u = units[i]
        try:
            if _has_attr(u, "permissions") or _has_attr(u, "activities"):
                return u
        except Exception:
            pass
    return None
'''

ANCHOR = u"\n\ndef _do_action(cu, action_id, item_id, address, data):"
assert ANCHOR in s, "anchor _do_action not found"
s = s.replace(ANCHOR, HELPERS + ANCHOR, 1)

# ── 2) 动词分支：插在 manifest 分支之前（同为 APK 面，不依赖 code unit）──
VERB_BRANCH = u'''            elif verb == "find-dynamic-library":
                au = _apk_unit_of(units)
                if au is None:
                    raise ValueError("no apk unit found（该输入不是 APK/含 native 库的容器）")
                rows, err = _native_lib_rows(au)
                if err:
                    p["libs_error"] = err
                # 过滤：JEB_TARGET 优先，退化到 JEB_FILTER 正则
                want = target or ""
                sel = []
                for k in range(len(rows)):
                    nm = rows[k].get("name") or ""
                    rn = rows[k].get("real_name") or ""
                    up = rows[k].get("unit_path") or ""
                    if want:
                        if (nm == want or rn == want
                                or nm.endswith("/" + want)
                                or rn.endswith("/" + want)):
                            sel.append(rows[k])
                            continue
                        if want in nm or want in rn or want in up:
                            sel.append(rows[k])
                            continue
                    elif rx is not None:
                        if rx.search(nm) or rx.search(rn) or rx.search(up):
                            sel.append(rows[k])
                        continue
                    else:
                        sel.append(rows[k])
                    if limit and len(sel) >= limit:
                        break
                p["lib_count"] = len(rows)
                p["count"] = len(sel)
                p["libraries"] = sel
                if want and not sel:
                    p["note"] = u"未命中：%s（共 %d 个 native 库）" % (want, len(rows))
                p["ok"] = True

            elif verb == "manifest":'''
OLD = u'''            elif verb == "manifest":'''
assert s.count(OLD) == 1, "manifest anchor count != 1"
s = s.replace(OLD, VERB_BRANCH, 1)

io.open(P, "w", encoding="utf-8", newline="\n").write(s)
print("patched JebProbe.py: %d -> %d chars" % (orig_len, len(s)))
