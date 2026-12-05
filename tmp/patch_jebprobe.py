# -*- coding: utf-8 -*-
"""给 JebProbe.py 追加 9 个 MCP 对等动词（依据 JebMcpServer 1.3.0 反编译实现）。

顺序：
  1) 在 import 段后补 DecompilationOptions / 需要的类
  2) 插入 9 个 verb 的分发（放在 create-package / move-to-package 同层）
  3) 追加辅助函数

每项对应的官方实现（jadx 反编译 JebMcpServer.class 得到）：
  get_unit_input_data   : input.getChannel() + position(off) + read(ByteBuffer)   <=10KiB
  add_artifact          : project.processArtifact(File(path))
  save_project          : engctx.saveProject(project.getKey())
  add_bytecode_to_dex   : dex.addDex(new FileInput(path))
  bulk_auto_rename      : new DexBulkItemRenamer(dex, 7, 20, null).process(false, true)
  rename_pseudo_vars    : DexDecompilerUnit.setIdentifierName(maddr, old, new)
  list_decompiler_events: dexdec.getGlobalDecompilationEvents() -> format(false,false)
  run_apk_unpacker      : IApkUnit.createGenericUnpacker(); 4 个 setter; attemptUnpack(); teardown()
  run_apk_analysis      : dex.getDecompiler().decompileAllMethods(
                              new DecompilationContext(
                                DecompilationOptions.Builder.newInstance().flags(315).build()))
"""
import io

P = "ops/jebdriver/JebProbe.py"
raw = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in raw
s = raw.replace("\r\n", "\n") if crlf else raw

# ── 1) 补 import ───────────────────────────────────────────────────────
anchor = "from com.pnfsoftware.jeb.core.units.code import ICodeUnit"
assert anchor in s, "import anchor missing"
add_imports = anchor + """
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
import sys as _jsys"""
if "from com.pnfsoftware.jeb.core.units.code import DecompilationOptions" not in s:
    s = s.replace(anchor, add_imports, 1)

# ── 2) 分发动词集合 ────────────────────────────────────────────────────
old_set = '''            elif verb in ("xrefs", "comments", "set-comment", "rename",
                          "hierarchy", "fields", "types", "packages",
                          "disasm", "method-info", "overrides",
                          "create-package", "move-to-package"):'''
new_set = '''            elif verb in ("input", "save"):
                # ── 项目级：不需要下钻到 code unit ──
                if verb == "input":
                    inp = u.getInput()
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
                        key = project.getKey()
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
                          "decompiler-events", "unpack", "analysis"):'''
assert old_set in s, "verb set anchor missing"
s = s.replace(old_set, new_set, 1)

# ── 3) 新动词主体：插在 move-to-package 分支结束之后 ──────────────────
anchor2 = '''                        else:
                            p["hint"] = (
                                "execute=False：只有 class/package 支持 MoveToPackage "
                                "（field/method 不支持）。当前 item_kind=%s"
                                % p["item_kind"])
'''
assert anchor2 in s, "move-to-package tail anchor missing"

new_verbs = anchor2 + '''
                    elif verb == "add-dex":
                        # 官方：IDexUnit.addDex(new FileInput(absPath))
                        if FileInput is None:
                            raise ValueError("FileInput 不可用")
                        if not flt:
                            raise ValueError("add-dex 需要 --filter <要并入的 dex 文件路径>")
                        if not File(flt).isFile():
                            raise ValueError("dex 文件不存在: %s" % flt)
                        p["add_dex_path"] = flt
                        p["strings_before"] = int(cu.getStringCount()) \\
                            if _has_attr(cu, "getStringCount") else None
                        cu.addDex(FileInput(File(flt).getAbsolutePath()))
                        p["strings_after"] = int(cu.getStringCount()) \\
                            if _has_attr(cu, "getStringCount") else None
                        p["merged"] = True

                    elif verb == "bulk-auto-rename":
                        # 官方：new DexBulkItemRenamer(dex, 7, 20, null).process(false, true)
                        if DexBulkItemRenamer is None:
                            raise ValueError("DexBulkItemRenamer 不可用")
                        cls_before = len(cu.getClasses()) \\
                            if _has_attr(cu, "getClasses") else None
                        ren = DexBulkItemRenamer(cu, 7, 20, None)
                        okr = ren.process(False, True)
                        p["process_ok"] = bool(okr)
                        p["count_of_renames"] = int(ren.getCountOfRenames())
                        p["classes_before"] = cls_before
                        p["classes_after"] = len(cu.getClasses()) \\
                            if _has_attr(cu, "getClasses") else None
                        if not okr:
                            raise ValueError("bulk rename 返回 False")

                    elif verb == "rename-pseudo-vars":
                        # 官方：IDexDecompilerUnit.setIdentifierName(maddr, old, new)
                        dec = _get_decompiler(cu)
                        if dec is None:
                            raise ValueError("没有可用的 decompiler")
                        if not flt or "=" not in flt:
                            raise ValueError(
                                "rename-pseudo-vars 需要 --filter oldname=newname")
                        old_n, new_n = flt.split("=", 1)
                        maddr = addr
                        if not maddr:
                            raise ValueError("rename-pseudo-vars 需要 <method_address>")
                        p["method_address"] = _safe(maddr)
                        p["old_name"] = old_n
                        p["new_name"] = new_n
                        # 官方语义：方法必须先反编译过
                        met = dec.getMethod(maddr, False)
                        p["method_cached"] = met is not None
                        if met is None:
                            dec.decompile(maddr)
                            met = dec.getMethod(maddr, False)
                            p["method_cached_after_decompile"] = met is not None
                        okr = dec.setIdentifierName(maddr, old_n, new_n)
                        p["renamed"] = bool(okr)
                        if not okr:
                            raise ValueError("setIdentifierName 返回 False")

                    elif verb == "decompiler-events":
                        dec = _get_decompiler(cu)
                        if dec is None:
                            raise ValueError("没有可用的 decompiler")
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

                    elif verb == "unpack":
                        apk = _find_apk_unit(u) if _has_attr(u, "createGenericUnpacker") else None
                        if apk is None:
                            apk = u if _has_attr(u, "createGenericUnpacker") else None
                        if apk is None:
                            raise ValueError("目标不是 IApkUnit")
                        up = apk.createGenericUnpacker()
                        up.setAllowExternalPlugins(True)
                        up.setIntegrateRecoveredDexFiles(True)
                        up.setUseRecoveredSoFiles(True)
                        up.setAttemptResourcesRecovery(True, True)
                        if limit:
                            up.setMaxExecutionTime(int(limit) * 1000)
                        before = _unpack_counts(up)
                        p["before"] = before
                        okr = None
                        try:
                            okr = up.attemptUnpack()
                            p["attempt_unpack"] = bool(okr)
                        finally:
                            try:
                                up.teardown()
                            except Exception:
                                pass
                        p["after"] = _unpack_counts(up)

                    elif verb == "analysis":
                        dec = _get_decompiler(cu)
                        if dec is None:
                            raise ValueError("没有可用的 decompiler")
                        dctx = DecompilationContext(
                            DecompilationOptions.Builder.newInstance()
                            .flags(315).build())
                        p["events_before"] = len(
                            dec.getGlobalDecompilationEvents() or [])
                        okr = dec.decompileAllMethods(dctx)
                        p["decompile_all_ok"] = bool(okr)
                        p["events_after"] = len(
                            dec.getGlobalDecompilationEvents() or [])

                    elif verb == "save":
                        # 已在上方项目级分支处理
                        pass
'''
s = s.replace(anchor2, new_verbs, 1)

# ── 4) 追加辅助函数（放末尾） ─────────────────────────────────────────
helpers = '''

# ── 新增动词用到的辅助 ──────────────────────────────────────────────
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
    """IGenericUnpacker 的四类 recovered 计数。"""
    out = {}
    for m in ("getRecoveredDexHashes", "getRecoveredSoHashes",
              "getRecoveredArscHashes", "getRecoveredAssetHashes"):
        try:
            out[m.replace("getRecovered", "").replace("Hashes", "").lower()] = \\
                len(getattr(up, m)() or [])
        except Exception:
            out[m] = None
    return out
'''
if "_get_decompiler(cu)" not in s.split("# ── 新增动词用到的辅助")[-1]:
    s = s.rstrip("\n") + helpers

out = s.replace("\n", "\r\n") if crlf else s
io.open(P, "w", encoding="utf-8", newline="").write(out)
print("patched JebProbe.py crlf=%s lines=%d" % (crlf, out.count("\n") + 1))
