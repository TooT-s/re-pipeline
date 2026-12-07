"""gate: ghidra 在 rsize=0 / 加密段 / VMP 节上的函数识别判据

task-2 的问题不是「ghidra 报了多少」，而是：
  ghidra 报 0 的时候，那是「结构上确实没有可反汇编字节」，还是「它根本没尝试」？
这两件事在证据上完全等价，除非判据能区分它们。

判据设计原则（本工作区 §0.4）：每条阴性结论都必须有阳性对照。
对照组用同一个 PE 的**同一节**，只改一个字节字段（rsize），
这样「报 0」与「报 N」之间唯一的变量就是字节的有无 —— 这才是因果。

  G1   阳性对照：ACE-BASE.sys .text（704 KB 正常 x86 代码）必须报 >= 1000
       —— 这条挂了，后面所有「报 0」都不是结论，是工具坏了
  G2   rsize=0 的可执行段必须**被映射**（块存在），但必须**没有字节**
  G3   rsize=0 的段上 ghidra 报 0 个函数
  G4   同一文件内 rsize>0 的可执行段必须报 > 0（否则 G3 是「整体没跑」）
  G5   **因果对照**（决定性）：把 .vmp 的 rsize 改成 vsize 并填入真代码
       → .vmp 上必须报出函数；填入全零 → 必须报 0 但 initialized=True。
       这直接证明 ghidra 在 .vmp 上有分析通路，「报 0」是输入为空而不是护栏。
  G6   形状泛化：ghidra 在 .tvm0 上不得出现 1-3 字节密集入口（BN 有 142 个）
  G7   by_section 只列有函数的段 → 消费者看不见 .vmp 存在（真实盲区）
  G8   caps 不得在「段空」时误报 truncated
  G9   跨后端：BN 在同一 rsize=0 段上同样报 0（PE 装载层事实，非 ghidra 私有）
       反例：BN 在加密 .boot 上凭空造 311 个
  G10  GameAssembly.dll: il2cpp 段（元数据+代码）vs .upx0 段
  G11  ground truth：264 个 .tvm0 真调用目标，ghidra 命中 264/279=94.6%，
       BN 命中 264/6274=4.2%（从 .pdata 原始边界独立重算，不引报告）
  G12  诚实度：funcs 输出里对「跳过的段」一字不提（无 .vmp 标记）

用法：
  D:/python.exe tmp/gate_ghidra_hard.py            # 用缓存（若已跑过）
  D:/python.exe tmp/gate_ghidra_hard.py --fresh    # 强制重跑全部后端调用
"""
import sys, os, json, struct, subprocess, statistics as st

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = r"C:/Users/20484/Documents/Default Project"
PY = r"D:/python.exe"
DG = r"C:/Users/20484/Desktop/DGLite6111742_x64/DiskGenius.exe"
HRK = r"C:/Users/20484/Downloads/hrkill-1.0.0.201.exe"
ACE = r"D:/Wuthering Waves/Wuthering Waves Game/Client/Binaries/Win64/AntiCheatExpert/ACE-BASE.sys"
GAM = r"D:/miHoYo Launcher/games/ZenlessZoneZero Game/GameAssembly.dll"

CACHE = os.path.join(ROOT, "tmp", "_gate_ghidra_hard_cache")
os.makedirs(CACHE, exist_ok=True)
FRESH = "--fresh" in sys.argv

# 已有测量结果（前面几轮落盘的），优先复用，避免重跑 576 MB
PREBUILT = {
    ("cli-ghidra", "funcs", "ACE-BASE.sys"): "tmp/gh_ace_funcs.json",
    ("cli-ghidra", "funcs", "DiskGenius.exe"): "tmp/gh_dg_funcs.json",
    ("cli-ghidra", "funcs", "hrkill-1.0.0.201.exe"): "tmp/gh_hrkill_funcs.json",
    ("cli-ghidra", "segments", "DiskGenius.exe"): "tmp/gh_dg_segments.json",
    ("cli-ghidra", "segments", "hrkill-1.0.0.201.exe"): "tmp/gh_hrkill_segments.json",
    ("cli-bn", "funcs", "DiskGenius.exe"): "tmp/bn_dg_funcs.json",
    ("cli-bn", "funcs", "hrkill-1.0.0.201.exe"): "tmp/bn_hrkill_funcs.json",
    ("cli-bn", "funcs", "ACE-BASE.sys"): "tmp/_bn_funcs_all.json",
    ("cli-ghidra", "funcs", "GameAssembly.dll"): "tmp/gh_gam_funcs.json",
    ("cli-ghidra", "funcs", "_ctl_vmp_backed.exe"): "tmp/gh_ctl_vmp_backed.json",
    ("cli-ghidra", "funcs", "_ctl_vmp_zeros.exe"): "tmp/gh_ctl_vmp_zeros.json",
    ("cli-ghidra", "segments", "_ctl_vmp_backed.exe"): "tmp/gh_ctl_vmp_backed_seg.json",
    ("cli-ghidra", "segments", "_ctl_vmp_zeros.exe"): "tmp/gh_ctl_vmp_zeros_seg.json",
}

PASS, FAIL, SKIP = [], [], []


def check(name, cond, detail=""):
    if cond is None:
        SKIP.append((name, detail))
        print("  [SKIP] %-58s %s" % (name, detail))
        return
    (PASS if cond else FAIL).append((name, detail))
    print("  [%s] %-58s %s" % ("PASS" if cond else "FAIL", name, detail))


def call(backend, verb, args, timeout=7200):
    """调用聚合器，结果落盘后再读 —— 不靠管道判断成败。

    ## 缓存键必须含**会改变结果的参数**
    2026-12-08：tag 只用 `backend_verb_basename`，于是 G8c 的
    `funcs(ACE, limit=8)` 命中了 PREBUILT 里 `funcs(ACE)` 的全量结果
    （3348 条），拿一份「没截断的全量」去断言「截断标志必须为 true」，
    FAIL 的是 gate 自己的缓存碰撞，不是 caps 的缺陷。
    现在把 limit/filter 编进 tag，并禁止 limit/filter 调用复用 PREBUILT。
    """
    base = os.path.basename(args.get("binary", "x"))
    varies = {k: v for k, v in args.items() if k in ("limit", "filter") and v}
    tag = "%s_%s_%s" % (backend, verb, base)
    if varies:
        tag += "_" + "_".join("%s%s" % (k, varies[k]) for k in sorted(varies))
    path = os.path.join(CACHE, tag + ".json")
    if not FRESH and not varies and not (os.path.isfile(path)
                                         and os.path.getsize(path) > 0):
        pre = PREBUILT.get((backend, verb, base))
        if pre:
            pp = os.path.join(ROOT, pre)
            if os.path.isfile(pp) and os.path.getsize(pp) > 0:
                path = pp
            elif os.path.isfile(pp):
                # 预置文件存在但为空 = 上一轮测量尚未完成。
                # 576 MB 的分析不能因为一次 gate 调用重跑，直接判「未完成」。
                print("    [pending] %s %s 的预置结果 %s 为空（测量未完成）"
                      % (backend, verb, pre))
                return None
    if FRESH or not (os.path.isfile(path) and os.path.getsize(path) > 0):
        # ## 超时必须落成可诊断的 SKIP，不能抛到顶层
        #
        # 2026-12-08：G10 分析 GameAssembly.dll（576 MB / il2cpp 448 MB）。
        # Ghidra 会尝试逐函数分析这 448 MB 代码段，实测 CPU 已烧 94 分钟仍未
        # 返回。`subprocess.run(timeout=7200)` 抛的 TimeoutExpired **无人捕获**，
        # 会一路炸到 gate 顶层 —— 整份报告消失，只剩一条 traceback。
        # 这正好又是「失败形态看起来正常」的镜像：这次是「崩溃吞掉整份结论」。
        # 现在超时落成一条明确的 [timeout] 记录并返回 None，下游按「未完成」处理。
        try:
            p = subprocess.run(
                [PY, os.path.join(ROOT, "ops/cli_backends.py"), "call",
                 backend, verb, json.dumps(args)],
                capture_output=True, cwd=ROOT, timeout=timeout,
                env=dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8"))
        except subprocess.TimeoutExpired:
            print("    [timeout] %s %s %s 超过 %ds 未返回 —— 记为未完成，"
                  "不写缓存（该样本需单独的后台测量）"
                  % (backend, verb, base, timeout))
            return None
        # ## 「文件非空」不等于「缓存可用」
        #
        # 2026-12-08：tmp/gh_gam_funcs.json（763 B）里是一段聚合器 traceback，
        # 但缓存校验只问 `getsize(path) > 0`，于是这次**崩溃**被当成测量结果
        # 固化了 —— 后面每次跑 gate 都读到同一份 traceback，而真正的原因
        # （聚合器 bytes 序列化缺陷）被它自己掩盖。
        # 现在落盘前先确认 stdout 是合法 JSON；不是就不写缓存，让下次重跑。
        blob = p.stdout or b""
        body = blob.decode("utf-8", "backslashreplace").strip()
        valid = False
        try:
            json.loads(body)
            valid = True
        except ValueError:
            valid = False
        if valid:
            with open(path, "wb") as fh:
                fh.write(blob)
        else:
            tail = [ln for ln in body.splitlines() if ln.strip()][-3:]
            print("    [nocache] %s %s 的输出不是 JSON，不缓存（rc=%s）末行: %s"
                  % (backend, verb, p.returncode, " | ".join(tail)[:200]))
            return None
    raw = open(path, "rb").read().decode("utf-8", "backslashreplace").strip()
    # ## 定位 JSON 不能靠 raw.find("{")
    #
    # 2026-12-08 实际踩到：tmp/gh_gam_funcs.json 里是聚合器的 Python
    # traceback，其中 `f'Object of type {o.__class__.__name__} '` 含有 `{`，
    # 于是 raw.find("{") 从 traceback 中间开始切，json.loads 报
    #   JSONDecodeError: Expecting property name enclosed in double quotes:
    #   line 1 column 2 (char 1)
    # ——一个「聚合器崩了」被伪装成「JSON 格式不对」，两者修法完全不同，
    # 而且当时 gate 直接把这次崩溃当成 G9–G12 的测量结果缓存下来了
    # （缓存校验只看文件非空）。
    #
    # 现在：先整份解析；不行再找**行首**的 `{`（聚合器输出是 indent=2 的
    # 多行 JSON，顶层大括号一定在行首）；仍不行就明确报「非 JSON」，并
    # 把 traceback 的末行带出来 —— 那是崩溃的真正原因。
    try:
        return json.loads(raw)
    except ValueError:
        pass
    for line in raw.splitlines():
        if line.rstrip() == "{":
            cand = raw[raw.index(line):]
            try:
                return json.loads(cand)
            except ValueError:
                break
    tail = [ln for ln in raw.splitlines() if ln.strip()][-3:]
    print("    [debug] %s %s -> 非 JSON（%s, %dB）末行: %s"
          % (backend, verb, path, len(raw), " | ".join(tail)[:200]))
    return None


def payload(d):
    return ((d or {}).get("json") or {}).get("payload") or {}


def caps(d):
    return ((d or {}).get("json") or {}).get("caps") or {}


def rows_of(d):
    return payload(d).get("functions") or []


def sec_table(path):
    """PE 节表: name -> dict(va_lo, va_hi, vsize, rsize, exec, hdr_off)."""
    import pefile
    pe = pefile.PE(path, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    out = {}
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("latin-1")
        vs, rs = s.Misc_VirtualSize, s.SizeOfRawData
        out[nm or "<blank%d>" % s.VirtualAddress] = {
            "va_lo": ib + s.VirtualAddress,
            "va_hi": ib + s.VirtualAddress + max(vs, rs),
            "vsize": vs, "rsize": rs,
            "exec": bool(s.Characteristics & 0x20000000),
            "hdr_off": s.get_file_offset(),
            "ptr": s.PointerToRawData,
        }
    return out


def in_sec(rows, sec):
    return [r for r in rows if sec["va_lo"] <= r["ea"] < sec["va_hi"]]


def spacing(eas):
    eas = sorted(set(eas))
    if len(eas) < 2:
        return {"n": len(eas), "median": None, "min": None, "le3": 0}
    g = sorted(b - a for a, b in zip(eas, eas[1:]))
    return {"n": len(eas), "median": st.median(g), "min": g[0],
            "le1": sum(1 for x in g if x <= 1), "le3": sum(1 for x in g if x <= 3),
            "le4": sum(1 for x in g if x <= 4)}


def starts_inside_body(rows):
    """函数起点落在另一个函数体内 = 逻辑矛盾，真实代码不会有。"""
    order = sorted((r["ea"], r.get("size") or 0) for r in rows)
    bad = 0
    for idx, (e, _) in enumerate(order):
        for j in range(max(0, idx - 64), idx):
            oe, osz = order[j]
            if osz and oe < e < oe + osz:
                bad += 1
                break
    return bad


def make_control(src, dst, mode):
    """只改 .vmp 段的 SizeOfRawData/PointerToRawData —— 单变量对照。"""
    if os.path.isfile(dst) and os.path.getsize(dst) > 0:
        return dst
    import pefile
    raw = bytearray(open(src, "rb").read())
    pe = pefile.PE(data=bytes(raw), fast_load=True)
    t = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".vmp"][0]
    boot = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".boot"][0]
    hdr, vsize = t.get_file_offset(), t.Misc_VirtualSize
    if mode == "zeros":
        blob = b"\x00" * vsize
    else:  # 真代码：拿 .boot 的真实指令填进去
        code = bytes(raw[boot.PointerToRawData:
                         boot.PointerToRawData + boot.SizeOfRawData])
        blob = (code * (vsize // len(code) + 1))[:vsize]
    ptr = len(raw)
    raw += blob
    struct.pack_into("<I", raw, hdr + 16, vsize)   # SizeOfRawData
    struct.pack_into("<I", raw, hdr + 20, ptr)     # PointerToRawData
    open(dst, "wb").write(bytes(raw))
    return dst


def tvm0_ground_truth():
    """从 .pdata 原始边界独立重算 .tvm0 的真实 call/jmp 目标 —— 不引报告。"""
    import pefile, re
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    pe = pefile.PE(ACE, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    raw = open(ACE, "rb").read()
    S = {}
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("latin-1")
        S[nm] = (ib + s.VirtualAddress, s.SizeOfRawData, s.PointerToRawData)
    tlo, trs, _ = S[".tvm0"]
    thi = tlo + trs
    pd = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".pdata"][0]
    ents, covering = [], 0
    for i in range(0, pd.SizeOfRawData, 12):
        b, e, _u = struct.unpack_from("<III", raw, pd.PointerToRawData + i)
        if b == 0 and e == 0:
            break
        ents.append((ib + b, ib + e))
        if tlo <= ib + b < thi:
            covering += 1
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    tg = set()
    for b, e in ents:
        if not (0 < e - b <= 200000):
            continue
        for nm, (bva, brs, bptr) in S.items():
            if bva <= b < bva + max(brs, 65536):
                off = b - bva
                code = raw[bptr + off:bptr + off + min(e - b, max(0, brs - off))]
                break
        else:
            continue
        for ins in md.disasm(code, b):
            if ins.mnemonic in ("call", "jmp"):
                m = re.match(r"^0x([0-9a-f]+)$", ins.op_str)
                if m and tlo <= int(m.group(1), 16) < thi:
                    tg.add(int(m.group(1), 16))
    return {"pdata_n": len(ents), "pdata_covering_tvm0": covering,
            "targets": tg, "tlo": tlo, "thi": thi}


def entropy_of(path, sec):
    """按 PE 节表取原始字节算香农熵 —— 用来标定「这段是不是代码」。"""
    import pefile, math, collections
    pe = pefile.PE(path, fast_load=True)
    raw = open(path, "rb").read()
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("latin-1")
        if nm == sec:
            if s.SizeOfRawData == 0:
                return None
            b = raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
            c = collections.Counter(b)
            n = len(b)
            return -sum((v / n) * math.log2(v / n) for v in c.values())
    return None


print("=" * 92)
print("ghidra 硬样本判据 gate —— rsize=0 / 加密段 / VMP 节")
print("=" * 92)

# ─────────────────────────────────────────────────────────────────────
print("\n## G1 阳性对照（缺了它后面全不成立）")
ace = call("cli-ghidra", "funcs", {"binary": ACE})
ace_bs = payload(ace).get("by_section") or {}
ace_rows = rows_of(ace)
ace_sect = sec_table(ACE)
ace_text = in_sec(ace_rows, ace_sect[".text"])
e_ace_text = entropy_of(ACE, ".text")
check("G1 ACE-BASE.sys .text 报 >= 1000 个函数（阳性对照）",
      len(ace_text) >= 1000,
      ".text=%d total=%s" % (len(ace_text), payload(ace).get("total")))
check("G1b .text 是正常低熵代码（熵 < 6.5 → 不是加密段）",
      e_ace_text is not None and e_ace_text < 6.5,
      "entropy=%.3f rsize=%d ← 判据的「工具没坏」参照"
      % (e_ace_text or -1, ace_sect[".text"]["rsize"]))

# ─────────────────────────────────────────────────────────────────────
print("\n## G2/G3 DiskGenius .vmp —— vsize=11878400 rsize=0 exec")
dg = call("cli-ghidra", "funcs", {"binary": DG})
dg_seg = call("cli-ghidra", "segments", {"binary": DG})
dg_rows, dg_sect = rows_of(dg), sec_table(DG)
dg_segs = {s.get("name"): s for s in (payload(dg_seg).get("segments") or [])}
vmp = dg_segs.get(".vmp") or {}
boot = dg_segs.get(".boot") or {}

check("G2 .vmp 被映射进内存（块存在，不是没装载）", bool(vmp),
      "0x%x-0x%x size=%s" % (vmp.get("start", 0), vmp.get("end", 0), vmp.get("size")))
check("G2b .vmp x=True（可执行权限确实给了）", vmp.get("x") is True,
      "r=%s w=%s x=%s" % (vmp.get("r"), vmp.get("w"), vmp.get("x")))
check("G2c .vmp initialized=False（无原始字节 → 无可反汇编输入）",
      vmp.get("initialized") is False,
      "initialized=%s  ⇔ PE rsize=%d"
      % (vmp.get("initialized"), dg_sect[".vmp"]["rsize"]))
check("G3 ghidra 在 .vmp 上报 0 个函数",
      len(in_sec(dg_rows, dg_sect[".vmp"])) == 0,
      "rows_in_vmp=%d file_total=%d" % (len(in_sec(dg_rows, dg_sect[".vmp"])),
                                        payload(dg).get("total")))
check("G3b rsize==0 由 PE 头确认（不是从输出反推）",
      dg_sect[".vmp"]["rsize"] == 0,
      "vsize=%d rsize=%d exec=%s"
      % (dg_sect[".vmp"]["vsize"], dg_sect[".vmp"]["rsize"], dg_sect[".vmp"]["exec"]))

print("\n## G4 同文件内对照：rsize>0 的可执行段必须报 > 0")
boot_rows = in_sec(dg_rows, dg_sect[".boot"])
check("G4 .boot (rsize=6959616) 报 > 0 个函数", len(boot_rows) > 0,
      "rows_in_boot=%d rsize=%d" % (len(boot_rows), dg_sect[".boot"]["rsize"]))
check("G4b .boot initialized=True（所以这一节真的被分析了）",
      boot.get("initialized") is True, "initialized=%s" % boot.get("initialized"))
check("G4c 两个可执行段唯一差异就是字节有无（.vmp 无 / .boot 有）",
      (vmp.get("initialized") is False) and (boot.get("initialized") is True),
      ".vmp init=False → 0 fn ; .boot init=True → %d fn" % len(boot_rows))

print("\n## G4d 第二独立样本：hrkill UPX0（vsize=6393856 rsize=0 exec）")
hrk = call("cli-ghidra", "funcs", {"binary": HRK})
hrk_seg = call("cli-ghidra", "segments", {"binary": HRK})
hrk_rows, hrk_sect = rows_of(hrk), sec_table(HRK)
hrk_segs = {s.get("name"): s for s in (payload(hrk_seg).get("segments") or [])}
up0 = hrk_segs.get("UPX0") or {}
up0_rows = in_sec(hrk_rows, hrk_sect["UPX0"])
up1_rows = in_sec(hrk_rows, hrk_sect["UPX1"])
check("G4d-1 UPX0 被映射且 x=True 且 initialized=False",
      bool(up0) and up0.get("x") is True and up0.get("initialized") is False,
      "size=%s x=%s init=%s" % (up0.get("size"), up0.get("x"), up0.get("initialized")))
check("G4d-2 ghidra 在 UPX0 上报 0 个函数", len(up0_rows) == 0,
      "rows_in_upx0=%d total=%d" % (len(up0_rows), len(hrk_rows)))
check("G4d-3 UPX1 (rsize=2215936) 报 > 0（同文件内对照）", len(up1_rows) > 0,
      "rows_in_upx1=%d" % len(up1_rows))

# ─────────────────────────────────────────────────────────────────────
print("\n## G5 因果对照（决定性）：只改 .vmp 的 rsize，看函数数变不变")
ctl_backed = os.path.join(ROOT, "tmp", "_ctl_vmp_backed.exe")
ctl_zeros = os.path.join(ROOT, "tmp", "_ctl_vmp_zeros.exe")
make_control(DG, ctl_backed, "code")
make_control(DG, ctl_zeros, "zeros")
print("     对照件：%s (rsize:=vsize, 填 .boot 真代码)" % os.path.basename(ctl_backed))
print("              %s (rsize:=vsize, 填全零)      " % os.path.basename(ctl_zeros))

c_back = call("cli-ghidra", "funcs", {"binary": ctl_backed, "limit": 8})
c_back_seg = call("cli-ghidra", "segments", {"binary": ctl_backed})
c_zero = call("cli-ghidra", "funcs", {"binary": ctl_zeros, "limit": 8})
c_zero_seg = call("cli-ghidra", "segments", {"binary": ctl_zeros})

cb_bs = payload(c_back).get("by_section") or {}
cb_segs = {s.get("name"): s for s in (payload(c_back_seg).get("segments") or [])}
cz_bs = payload(c_zero).get("by_section") or {}
cz_segs = {s.get("name"): s for s in (payload(c_zero_seg).get("segments") or [])}

cb_vmp = cb_segs.get(".vmp") or {}
cz_vmp = cz_segs.get(".vmp") or {}

check("G5a 填真代码后 .vmp 被映射", bool(cb_vmp),
      "0x%x-0x%x size=%s" % (cb_vmp.get("start", 0), cb_vmp.get("end", 0),
                             cb_vmp.get("size")))
check("G5b 填真代码后 .vmp 上 ghidra 报出函数（>0）",
      cb_bs.get(".vmp", 0) > 0,
      "by_section[.vmp]=%s  total=%s  ← 同一文件、只改 rsize"
      % (cb_bs.get(".vmp"), payload(c_back).get("total")))
check("G5c 原文件无字节时 .vmp initialized=False（供对照）",
      vmp.get("initialized") is False,
      "原 init=%s ; 真代码 init=%s ; 全零 init=%s"
      % (vmp.get("initialized"), cb_vmp.get("initialized"),
         cz_vmp.get("initialized")))
check("G5d 填全零后 .vmp initialized=True 但报 0 个函数（试过，全零不成函数）",
      cz_vmp.get("initialized") is True and cz_bs.get(".vmp", 0) == 0,
      "全零 init=%s by_section[.vmp]=%s total=%s"
      % (cz_vmp.get("initialized"), cz_bs.get(".vmp"), payload(c_zero).get("total")))
check("G5e 结论：ghidra 在 .vmp 上有完整分析通路，「报 0」由字节有无决定",
      cb_bs.get(".vmp", 0) > 0 and cz_bs.get(".vmp", 0) == 0
      and len(in_sec(dg_rows, dg_sect[".vmp"])) == 0,
      "无字节(rsize=0)→0 fn ; 全零(rsize=vsize)→0 fn ; 真代码(rsize=vsize)→%s fn"
      % cb_bs.get(".vmp"))
check("G5f 「0」不是容量上限：total 从 %s 涨到 %s"
      % (payload(dg).get("total"), payload(c_back).get("total")),
      payload(c_back).get("total", 0) > payload(dg).get("total", 0),
      "填字节后多出 %d 个函数，其中 .vmp 自己 %s 个"
      % (payload(c_back).get("total", 0) - payload(dg).get("total", 0),
         cb_bs.get(".vmp")))

# ─────────────────────────────────────────────────────────────────────
print("\n## G6 形状泛化：ACE-BASE.sys .tvm0 上不得出现密集入口")
gt = tvm0_ground_truth()
tvm_rows = in_sec(ace_rows, ace_sect[".tvm0"])
sp_gh = spacing([r["ea"] for r in tvm_rows])
bn_ace = call("cli-bn", "funcs", {"binary": ACE})
bn_ace_rows = rows_of(bn_ace)
bn_tvm = in_sec(bn_ace_rows, ace_sect[".tvm0"])
sp_bn = spacing([r["ea"] for r in bn_tvm])

check("G6  .tvm0 有真函数可分析", sp_gh["n"] >= 100, "ghidra n=%d" % sp_gh["n"])
check("G6b ghidra .tvm0 间距<=3 的入口数 == 0", sp_gh["le3"] == 0,
      "median=%s min=%s le1=%d le3=%d"
      % (sp_gh["median"], sp_gh["min"], sp_gh["le1"], sp_gh["le3"]))
check("G6c ghidra .tvm0 间距中位数 >= 64", (sp_gh["median"] or 0) >= 64,
      "median=%s min=%s" % (sp_gh["median"], sp_gh["min"]))
check("G6d BN .tvm0 间距<=3 的入口数 > 100（对加密数据猜）",
      sp_bn["le3"] > 100,
      "median=%s min=%s le1=%d le3=%d le4=%d"
      % (sp_bn["median"], sp_bn["min"], sp_bn["le1"], sp_bn["le3"], sp_bn["le4"]))
check("G6e BN 入口数是 ghidra 的 >= 10 倍", sp_bn["n"] >= 10 * sp_gh["n"],
      "bn=%d ghidra=%d (%.1fx)" % (sp_bn["n"], sp_gh["n"], sp_bn["n"] / max(1, sp_gh["n"])))

print("\n## G6f 逻辑自洽：起点落在别的函数体内 = 同一次跑里自相矛盾")
gh_inside = starts_inside_body(tvm_rows)
bn_inside = starts_inside_body(bn_tvm)
check("G6f ghidra .tvm0 无互含（0 个起点落在别的函数体内）", gh_inside == 0,
      "ghidra %d/%d (%.1f%%)" % (gh_inside, len(tvm_rows), 100.0 * gh_inside / max(1, len(tvm_rows))))
check("G6g BN .tvm0 有大量互含（>10%）", bn_inside > 0.10 * len(bn_tvm),
      "bn %d/%d (%.1f%%)" % (bn_inside, len(bn_tvm), 100.0 * bn_inside / max(1, len(bn_tvm))))
check("G6h ghidra .tvm0 函数体<=4 字节的个数 <= 1%", 
      sum(1 for r in tvm_rows if (r.get("size") or 0) <= 4) <= 0.01 * len(tvm_rows) + 1,
      "ghidra tiny=%d ; bn tiny=%d"
      % (sum(1 for r in tvm_rows if (r.get("size") or 0) <= 4),
         sum(1 for r in bn_tvm if (r.get("size") or 0) <= 4)))

# ─────────────────────────────────────────────────────────────────────
print("\n## G7 by_section 的盲区：0 函数的可执行段必须留键（已修 2026-12-08）")
# 修复前：by_section={".boot":2}，.vmp 无键 → 消费者看不见 11.9 MB 可执行区。
# 修复后：0 函数段留键值为 0，并另给 skipped_sections 说明原因。
dg_bs = payload(dg).get("by_section") or {}
dg_exec_secs = [k for k, v in dg_sect.items() if v["exec"]]
dg_bs_keys = list(dg_bs.keys())
check("G7 by_section 里必须含 .vmp 键且值为 0",
      ".vmp" in dg_bs and dg_bs.get(".vmp") == 0,
      "by_section=%s" % json.dumps(dg_bs, ensure_ascii=False))
# 原断言是 len(PE 可执行节)==len(by_section keys)，得 2 vs 3 判 FAIL —— 那是
# **gate 自己的错**：pefile 的 Characteristics & 0x20000000 与 ghidra 的 block
# .isExecute() 对"可执行"定义不同。DiskGenius.exe 的 SECTION.0 是 Themida 的段，
# ghidra 认为可执行、pefile 不认为。两个工具口径不同时，"相等"是错断言，
# 正确断言是**子集**：PE 认得出的每一个可执行节，都必须能在 by_section 里找到。
_dg_missing = [k for k in dg_exec_secs if k not in dg_bs]
check("G7b PE 的每个可执行节都在 by_section 里有键（子集，非相等）",
      not _dg_missing,
      "缺失=%s ; PE 可执行节=%s 全部在 by_section=%s 中 ; 反向多出=%s（ghidra "
      "isExecute() 与 pefile Characteristics 口径不同，非缺陷）"
      % (_dg_missing, sorted(dg_exec_secs), dg_bs_keys,
         sorted(set(dg_bs_keys) - set(dg_exec_secs))))
check("G7c 但整文件函数计数 > 0（不是整体失败）",
      payload(dg).get("total", 0) > 0,
      "total=%s" % payload(dg).get("total"))
check("G7d segments 动词能看见 .vmp（补救途径存在）", bool(vmp),
      "segments 返回 %d 块，含 .vmp"
      % len(payload(dg_seg).get("segments") or []))
# 新增：skipped_sections 必须**只**放 rsize=0 —— 契约（lead 2026-12-08）
# rsize>0 但 0 函数的段只在 by_section 里以 0 出现，不进 skipped。
# 混进来就又回到「某段 0 与整程序 0 不可区分」。
dg_skip = payload(dg).get("skipped_sections") or []
_vmp_skip = [s for s in dg_skip if s.get("name") == ".vmp"]
check("G7e skipped_sections 点名 .vmp 且 reason_code=no_raw_bytes",
      bool(_vmp_skip) and _vmp_skip[0].get("reason_code") == "no_raw_bytes",
      "skipped_sections=%s" % json.dumps(dg_skip, ensure_ascii=False)[:300])
# rsize 必须来自文件字节而不是 vsize —— 修复过程中这里写错过一版：
# getFileBytes() 返回 java.util.Optional，当对象用会把 vsize 当 rsize 报出来
# （.vmp 报 11878400，恰好把要证明的东西证反）。
check("G7f .vmp 的 rsize=0 而 vsize>0（量的是文件字节，不是虚拟大小）",
      bool(_vmp_skip) and _vmp_skip[0].get("rsize") == 0
      and (_vmp_skip[0].get("vsize") or 0) > 0,
      "rsize=%s vsize=%s" % (_vmp_skip[0].get("rsize") if _vmp_skip else None,
                             _vmp_skip[0].get("vsize") if _vmp_skip else None))
check("G7g skipped_sections 里**没有** rsize>0 的段（契约：只放 rsize=0）",
      all(s.get("rsize") in (0,) for s in dg_skip),
      "各段 rsize=%s" % [s.get("rsize") for s in dg_skip])
# rsize>0 却 0 函数的段必须留在 by_section 值为 0（DiskGenius 的 SECTION.0）
_dg_sec0 = [k for k in dg_bs if k.startswith("SECTION.")]
check("G7h rsize>0 且 0 函数的段留在 by_section 值 0（不混进 skipped）",
      all(dg_bs.get(k) == 0 for k in _dg_sec0)
      and not any(s.get("name") in _dg_sec0 for s in dg_skip),
      "by_section 的 SECTION.*=%s ; skipped 里是否混入=%s"
      % ([dg_bs.get(k) for k in _dg_sec0],
         any(s.get("name") in _dg_sec0 for s in dg_skip)))
# hrkill.exe：UPX0(rsize=0) -> skipped；UPX1(rsize=2215936) -> by_section=1
_hr = os.path.join(ROOT, "tmp/acc2_hr.json")
_hr_p = {}
if os.path.isfile(_hr):
    try:
        _hr_p = ((json.load(open(_hr, encoding="utf-8")).get("json") or {})
                 .get("payload") or {})
    except Exception:
        _hr_p = {}
_hr_bs = _hr_p.get("by_section") or {}
_hr_sk = _hr_p.get("skipped_sections") or []
check("G7i hrkill UPX1(rsize=2215936) 在 by_section 值 1；UPX0(rsize=0) 在 skipped",
      None if not _hr_p else (
          _hr_bs.get("UPX1") == 1 and _hr_bs.get("UPX0") == 0
          and [s.get("name") for s in _hr_sk] == ["UPX0"]),
      "by_section=%s skipped=%s"
      % (json.dumps(_hr_bs, ensure_ascii=False),
         [s.get("name") for s in _hr_sk]))

print("\n## G8 caps 完整性")
check("G8 .vmp 为 0 时 truncated 不为 true",
      caps(dg).get("truncated") is not True, json.dumps(caps(dg), ensure_ascii=False))
check("G8b total == returned（非截断）",
      caps(dg).get("total") == caps(dg).get("returned"),
      "total=%s returned=%s" % (caps(dg).get("total"), caps(dg).get("returned")))
# 对照必须用**能量到**的样本。原版用 GameAssembly(576 MB)，它带 limit 也跑不回来
# （实测 exit=4294967295 / stdout=""），于是这条「对照」永远 FAIL —— 一个测不出来的
# 对照和被证伪的判据在证据上无法区分，必须换成本可完成测量的样本。
# ACE-BASE.sys 有 3348 个函数，limit=8 必然截断，是真对照。
_g8c_src = call("cli-ghidra", "funcs", {"binary": ACE, "limit": 8})
g8c_caps = caps(_g8c_src) if _g8c_src else None
check("G8c 带 limit=8 时 caps 必须标 truncated（对照用 ACE 3348 函数）",
      None if g8c_caps is None else (g8c_caps.get("truncated") is True
                                     and g8c_caps.get("total", 0) > 8
                                     and g8c_caps.get("returned") == 8),
      "limit=8 的 caps=%s" % json.dumps(g8c_caps, ensure_ascii=False))

# ─────────────────────────────────────────────────────────────────────
print("\n## G9 跨后端：rsize=0 段报 0 是 PE 装载层事实")
bn_dg = call("cli-bn", "funcs", {"binary": DG})
bn_dg_rows = rows_of(bn_dg)
check("G9 BN 在 .vmp 上也报 0（与 ghidra 一致）",
      len(in_sec(bn_dg_rows, dg_sect[".vmp"])) == 0,
      "bn_rows_in_vmp=%d bn_total=%d" % (len(in_sec(bn_dg_rows, dg_sect[".vmp"])),
                                         len(bn_dg_rows)))
bn_hrk = call("cli-bn", "funcs", {"binary": HRK})
check("G9b BN 在 hrkill UPX0 上也报 0",
      len(in_sec(rows_of(bn_hrk), hrk_sect["UPX0"])) == 0,
      "bn_rows_in_upx0=%d bn_total=%d"
      % (len(in_sec(rows_of(bn_hrk), hrk_sect["UPX0"])), payload(bn_hrk).get("total")))

print("\n## G9c 反例：BN 在加密 .boot 上凭空造函数")
bn_boot = in_sec(bn_dg_rows, dg_sect[".boot"])
sp_bb = spacing([r["ea"] for r in bn_boot])
check("G9c BN .boot 报 > 100 个（加密数据上猜）", len(bn_boot) > 100,
      "bn_boot=%d vs ghidra_boot=%d" % (len(bn_boot), len(boot_rows)))
check("G9d ghidra 的 .boot 函数是 BN 的子集",
      set(r["ea"] for r in boot_rows) <= set(r["ea"] for r in bn_boot),
      "ghidra=%s ⊂ bn(%d)" % ([hex(r["ea"]) for r in boot_rows], len(bn_boot)))
check("G9e BN .boot 有 1-3 字节密集入口", sp_bb["le3"] > 5,
      "median=%s min=%s le3=%d" % (sp_bb["median"], sp_bb["min"], sp_bb["le3"]))
bn_inside_boot = starts_inside_body(bn_boot)
check("G9f BN .boot 有互含（自相矛盾）", bn_inside_boot > 0.10 * len(bn_boot),
      "bn %d/%d (%.1f%%) ; ghidra %d/%d"
      % (bn_inside_boot, len(bn_boot), 100.0 * bn_inside_boot / max(1, len(bn_boot)),
         starts_inside_body(boot_rows), len(boot_rows)))

# ─────────────────────────────────────────────────────────────────────
print("\n## G10 GameAssembly.dll（576 MB）：il2cpp vs .upx0 —— 本轮不测量")
# lead 的约束（m00887，2026-12-08）：**G10 不要再跑**。Ghidra 在 448 MB 的
# il2cpp 段上实测烧了 94 分钟 CPU 仍未返回。这里保留结构，但**不发起调用**
# —— 否则 `call()` 会先试 7200 秒超时，把整份 gate 拖成「跑了半小时没结果」，
# 而那与「gate 坏了」在证据上无法区分（就是本任务要修的同一类病）。
# 只要缓存里已有一份完成的测量（total 非 null）才做断言，否则一律 SKIP。
_gam_cache = os.path.join(CACHE, "cli-ghidra_funcs_GameAssembly.dll.json")
gam = None
if os.path.isfile(_gam_cache) and os.path.getsize(_gam_cache) > 0:
    try:
        gam = json.load(open(_gam_cache, encoding="utf-8"))
    except ValueError:
        gam = None
gam_bs = payload(gam).get("by_section") or {}
gam_sect = sec_table(GAM)
if gam and payload(gam).get("total") is not None:
    check("G10 GameAssembly 总函数数 > 0", payload(gam).get("total", 0) > 0,
          "total=%s by_section=%s" % (payload(gam).get("total"),
                                      json.dumps(gam_bs, ensure_ascii=False)))
    check("G10b il2cpp (rsize=448652800, 熵 6.606) 报 > 0 个函数",
          gam_bs.get("il2cpp", 0) > 0, "il2cpp=%s" % gam_bs.get("il2cpp"))
    # G10c 原本写的是 check(..., True, ...) —— 条件是个**字面量 True**，
    # 于是这条永远 PASS。它不是判据，只是一条记录；装成 check 的形状会让
    # 汇总里的 PASS 计数虚高（§0.4 第 2 条：一个 bug 可以整段失效而不留痕迹）。
    # 改成 None（SKIP）后它自己不出现在 PASS 里，也不假装通过。
    check("G10c .upx0 (rsize=20049920, 熵 7.618) 报 %s 个（仅记录，非判据）"
          % gam_bs.get(".upx0", 0), None,
          "upx0=%s il2cpp=%s .text=%s"
          % (gam_bs.get(".upx0"), gam_bs.get("il2cpp"), gam_bs.get(".text")))
    check("G10d .upx0 的 rsize != 0（所以它的 0 不能用 rsize=0 解释）",
          gam_sect[".upx0"]["rsize"] != 0,
          "vsize=%d rsize=%d exec=%s  ← 与 .vmp 的关键区别"
          % (gam_sect[".upx0"]["vsize"], gam_sect[".upx0"]["rsize"],
             gam_sect[".upx0"]["exec"]))
else:
    # 静态结构断言不依赖 ghidra 跑完 —— 它们仍能成立，且是 G10 里唯一
    # 「可离线验证」的部分。把它们留下，比整段跳过更有信息量。
    check("G10e .upx0 rsize=20049920 != 0（静态，离线可验）",
          gam_sect[".upx0"]["rsize"] == 20049920,
          "vsize=%d rsize=%d exec=%s"
          % (gam_sect[".upx0"]["vsize"], gam_sect[".upx0"]["rsize"],
             gam_sect[".upx0"]["exec"]))
    check("G10f il2cpp rsize=448652800 != 0（静态，离线可验）",
          gam_sect["il2cpp"]["rsize"] == 448652800,
          "vsize=%d rsize=%d exec=%s"
          % (gam_sect["il2cpp"]["vsize"], gam_sect["il2cpp"]["rsize"],
             gam_sect["il2cpp"]["exec"]))
    check("G10 GameAssembly.dll 未测量（lead 明令本轮不跑 576 MB）", None,
          "il2cpp 448 MB 实测烧 94 分钟 CPU 未返回；缓存无 total。"
          "静态节表断言已在上两条给出。")

# ─────────────────────────────────────────────────────────────────────
print("\n## G11 ground truth（从 .pdata 原始边界独立重算，不引报告）")
print("     .pdata RUNTIME_FUNCTION = %d 条，覆盖 .tvm0 的 = %d 条"
      % (gt["pdata_n"], gt["pdata_covering_tvm0"]))
print("     .tvm0 里被真实 call/jmp 指向的不同目标 = %d" % len(gt["targets"]))
check("G11a .pdata 覆盖 .tvm0 的条目数 == 0（PE 契约说这里没登记函数）",
      gt["pdata_covering_tvm0"] == 0,
      "pdata=%d covering_tvm0=%d" % (gt["pdata_n"], gt["pdata_covering_tvm0"]))
gh_hit = len(set(r["ea"] for r in tvm_rows) & gt["targets"])
bn_hit = len(set(r["ea"] for r in bn_tvm) & gt["targets"])
check("G11b ghidra 命中率 >= 90%（少报但准）",
      gh_hit >= 0.90 * len(gt["targets"]),
      "ghidra %d/%d = %.1f%%（precision 命中/报告 = %.1f%%）"
      % (gh_hit, len(gt["targets"]), 100.0 * gh_hit / max(1, len(gt["targets"])),
         100.0 * gh_hit / max(1, len(tvm_rows))))
check("G11c BN 命中率 <= 10%（多报 22 倍，全是噪声）",
      bn_hit <= 0.10 * len(bn_tvm),
      "bn %d/%d 报告 = %.1f%%（与 ghidra 命中同一个 %d 个目标）"
      % (bn_hit, len(bn_tvm), 100.0 * bn_hit / max(1, len(bn_tvm)), bn_hit))

# ─────────────────────────────────────────────────────────────────────
print("\n## G12 诚实度：跳过段必须自我说明（已修 2026-12-08）")
blob = json.dumps(dg, ensure_ascii=False)
check("G12 funcs 输出里必须出现 '.vmp' 字样（不再静默跳过）",
      ".vmp" in blob, "payload 里搜 '.vmp' → %s"
      % ("出现" if ".vmp" in blob else "未出现"))
check("G12b funcs 输出里含 rsize/initialized 等解释性字段",
      "rsize" in blob and "initialized" in blob,
      "消费者能拿到「为什么 0」的线索")
_dg_lim = ((dg or {}).get("json") or {}).get("limitations")
_g12c = None if _dg_lim is None else any("skipped_sections" in str(x) for x in _dg_lim)
check("G12c limitations 里记了 skipped_sections（不只有 by_section）",
      _g12c, "limitations=%s" % json.dumps(_dg_lim, ensure_ascii=False)[:300])
# 分档正确性。
# ⚠ envelope 必须从 **stdout** 取：`--out` 写的是 payload（ghidra-batch.py:2416-2419），
# 不是信封。2026-12-08 因此把 24 个样本的 verdict 全读成 None，白跑一轮。
def _envelope(binary, tag):
    p = subprocess.run([PY, os.path.join(ROOT, "ops/ghidra-batch.py"), "funcs",
                        binary, "--envelope"],
                       capture_output=True, cwd=ROOT, timeout=3600,
                       env=dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8"))
    body = p.stdout.decode("utf-8", "backslashreplace").strip()
    try:
        return json.loads(body), p.returncode
    except ValueError:
        print("    [debug] %s envelope 非 JSON（rc=%s）末 120B: %s"
              % (tag, p.returncode, body[-120:]))
        return None, p.returncode


_env_dg, _rc_dg = _envelope(DG, "DiskGenius")
_asserts = (_env_dg or {}).get("assertions") or []
_na = [a for a in _asserts if a.get("mode") == "not-applicable"]
_unk = [a for a in _asserts if a.get("verdict") == "unknown"]
check("G12d rsize=0 的段判 not-applicable（不是 unknown）",
      None if not _asserts else bool(_na),
      "not-applicable=%d 条: %s" % (len(_na), [a.get("claim") for a in _na][:2]))
# 契约：rsize>0 且 0 函数的段（DiskGenius 的 SECTION.0）**不进 skipped、
# 不判 unknown**，只在 by_section 里值 0。它既不是"跳过"也不是"没验完"，
# 是"验完了，这段没有入口"。
check("G12e rsize>0 且 0 函数的段不判 unknown（DiskGenius 仍 pass）",
      None if not _asserts else (not _unk and (_env_dg or {}).get("verdict") == "pass"),
      "verdict=%s unknown=%d 条 %s"
      % ((_env_dg or {}).get("verdict"), len(_unk),
         [(a.get("claim"), str(a.get("observed"))[:50]) for a in _unk][:2]))
# 阳性对照：真盲区分支（uninitialized / rsize_unknown）**必须**判 unknown。
# 没有现成样本能造出「量到有字节却说未初始化」，所以用假对象直测 evaluate
# 的分档逻辑 —— 这是判据自身的阳性对照，不是对工具的观测。
_src = open(os.path.join(ROOT, "ops/ghidra-batch.py"), encoding="utf-8").read()
_i, _j = _src.find("def _count_by("), _src.find("def open_and_run(")
_ns = {"json": json}
exec(compile(_src[_i:_j], "<extract>", "exec"), _ns)


class _Opt:
    def __init__(s, v): s.v = v
    def isPresent(s): return s.v is not None
    def get(s): return s.v


class _SI:
    def __init__(s, l, f): s._l, s._f = l, f
    def getLength(s): return s._l
    def getFileBytes(s): return _Opt(object() if s._f else None)


class _Blk:
    def __init__(s, n, sz, init, x, infos):
        s._n, s._s, s._i, s._x, s._infos = n, sz, init, x, infos
    def getName(s): return s._n
    def getSize(s): return s._s
    def isInitialized(s): return s._i
    def isExecute(s): return s._x
    def getSourceInfos(s): return s._infos


class _Mem:
    def __init__(s, b): s._b = b
    def getBlocks(s): return s._b


class _Prog:
    def __init__(s, b): s._m = _Mem(b)
    def getMemory(s): return s._m


# 一个能进真盲区分支的段：量到有 FileBytes，但 block 自称未初始化
_gap = _ns["_section_inventory"](
    _Prog([_Blk("WEIRD", 4096, False, True, [_SI(4096, True)])]), [], "section")
_codes = [s["reason_code"] for s in _gap[2]]
check("G12f 阳性对照：有字节却未初始化的段 -> unresolved/initialized（真盲区）",
      _codes == ["uninitialized"] and _gap[0].get("WEIRD") == 0,
      "unresolved codes=%s ; by_section[WEIRD]=%s"
      % (_codes, _gap[0].get("WEIRD")))
# 阳性对照：rsize=0 段必须在 by_section 留键 0 且进 skipped（只进 skipped）
_zero = _ns["_section_inventory"](
    _Prog([_Blk(".vmp", 11878400, False, True, [_SI(11878400, False)])]), [], "section")
check("G12g 阳性对照：rsize=0 的段 -> by_section 0 + skipped/no_raw_bytes",
      _zero[0].get(".vmp") == 0 and
      [s["reason_code"] for s in _zero[1]] == ["no_raw_bytes"],
      "by_section=%s skipped=%s"
      % (json.dumps(_zero[0], ensure_ascii=False),
         [s["reason_code"] for s in _zero[1]]))
# 阳性对照：rsize>0 且 0 函数 → 只在 by_section，**不进 skipped**（lead 的契约）
_nofunc = _ns["_section_inventory"](
    _Prog([_Blk("CODEISH", 65536, True, True, [_SI(65536, True)])]), [], "section")
check("G12i 阳性对照：rsize>0 且 0 函数 -> by_section 0，skipped 为空（契约）",
      _nofunc[0].get("CODEISH") == 0 and _nofunc[1] == [] and _nofunc[2] == [],
      "by_section=%s skipped=%d unresolved=%d"
      % (json.dumps(_nofunc[0], ensure_ascii=False), len(_nofunc[1]), len(_nofunc[2])))
# --filter 曾会污染段归属：过滤后 rows 里没有 .text，于是有 1780 个函数的
# .text 会被误报成「分析过、没找到入口」。现在段归属按 block 算，与 rows 解耦。
_filt = _ns["_section_inventory"](
    _Prog([_Blk(".text", 323584, True, True, [_SI(323584, True)])]),
    [{"ea": 1, "section": ".rdata"}], "section")   # 过滤后只剩非 .text 的一行
check("G12j --filter 不污染段归属：.text 有函数却全被过滤时不留跳过记录",
      _filt[1] == [] and _filt[2] == [],
      "skipped=%d unresolved=%d（.text 不该被误报为盲区）"
      % (len(_filt[1]), len(_filt[2])))
# 回归：未加壳的 NEG 样本不该因为新增判据而掉出 pass。
# 读 run3 的实测结果（envelope 从 stdout 取，verdict 才是真的）；
# run1/run2 分别因 --out 不是信封、以及 no_functions 误判 unknown 作废。
_pk = os.path.join(ROOT, "tmp/packenv/summary3.json")
_pk_rows = []
if os.path.isfile(_pk):
    try:
        _pk_rows = json.load(open(_pk, encoding="utf-8"))
    except Exception:
        _pk_rows = []
_neg = [r for r in _pk_rows if r.get("f", "").startswith("NEG__")]
# 断言口径：修复的承诺是「no_functions 不再被误判成没验完」，不是「24 个样本全 pass」。
# 两个 UPX 样本 total=0（函数表真空），assert_nonempty/assert_count 判 fail 是**正确**的
# —— A/B 已证修复前（git show HEAD 版）在同样两个上也是 total=0。要求全 pass 会把
# 正确结论判成回归，反过来教人放宽判据。
_pk_bad = [r for r in _pk_rows if r.get("v") == "partial" or r.get("unk")]
check("G12h 阴性对照：修复后无样本因新判据落 partial/unknown（fail 允许且必须允许）",
      None if not _pk_rows else (not _pk_bad),
      "%d 个样本 verdict 分布=%s ; 落 partial/unknown 的=%s"
      % (len(_pk_rows), {r.get("v") for r in _pk_rows},
         [(r.get("f"), r.get("v"), r.get("unk")) for r in _pk_bad]))
# 但 fail 的必须是「函数表本身为空」，不能是「因为跳过段才 fail」
_pk_fail = [r for r in _pk_rows if r.get("v") == "fail"]
check("G12h2 判 fail 的样本 total 全为 0（fail 的真原因是表真空，不是新判据）",
      None if not _pk_rows else all(
          (r.get("caps") or {}).get("total") == 0 for r in _pk_fail),
      "fail 样本 total=%s"
      % [(r.get("f"), (r.get("caps") or {}).get("total")) for r in _pk_fail])

# ─────────────────────────────────────────────────────────────────────
# 汇总。**最后一行固定为 `PASS n   FAIL m`** —— 下游要 grep 它做门控，
# 把分隔线放在末尾会让「最后一行」取到 `====` 而判不出结果。
print("\n" + "=" * 92)
print("PASS %d   FAIL %d   SKIP %d" % (len(PASS), len(FAIL), len(SKIP)))
for n, d in FAIL:
    print("  FAIL: %-56s %s" % (n, d))
for n, d in SKIP:
    print("  SKIP: %-56s %s" % (n, d))
print("-" * 92)
print("PASS %d   FAIL %d" % (len(PASS), len(FAIL)))
sys.exit(0 if not FAIL else 1)
