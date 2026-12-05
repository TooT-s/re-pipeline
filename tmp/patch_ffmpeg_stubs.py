# -*- coding: utf-8 -*-
"""给 install_stubs 补 FFmpeg libavutil 语义。

发现经过（2026-12-05）：
  CicadaUtils::base64enc(char const*, int) 内部调的是 PLT -> av_base64_encode，
  而不是自己实现；CicadaUtils::hmac_sha1 调的是 av_hmac_alloc/init/update/final。
  这两个都是 FFmpeg libavutil 的导出符号，在本库里是**未定义导入**，
  原来的桩一律返回 0 -> base64enc 的 `cbz x0` 跳过赋值 -> 返回未初始化的
  malloc 缓冲区，看起来像"函数坏了"，其实是桩不够。

av_base64_encode(char *out, size_t out_size, const uint8_t *in, size_t in_size) -> char*
av_base64_decode(uint8_t *out, const char *in, int out_size) -> int (字节数, 负数=失败)
av_hmac_alloc(int type) -> AVHMAC*   (0=MD5,1=SHA1,2=SHA224,3=SHA256,4=SHA384,5=SHA512)
av_hmac_init(ctx, key, len) -> int
av_hmac_update(ctx, data, len) -> void
av_hmac_final(ctx, dst, dstlen) -> int (写出的字节数)
"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TARGET = os.path.join(ROOT, "ops", "uc_batch_lib.py")
src = io.open(TARGET, encoding="utf-8").read()

# ── 1) 在 hook 里加 FFmpeg 分支 ──────────────────────────────────────
OLD_TAIL = '''            elif name == "clock_gettime":
                if x[1]:
                    _w64(x[1], 1700000000)
                    _w64(x[1] + 8, 0)
                ret = 0
            else:
                ret = 0'''
NEW_TAIL = '''            elif name == "clock_gettime":
                if x[1]:
                    _w64(x[1], 1700000000)
                    _w64(x[1] + 8, 0)
                ret = 0
            elif name == "av_base64_encode":
                # (char *out, size_t out_size, const uint8_t *in, size_t in_size)
                import base64 as _b64
                n = x[3]
                raw = bytes(uc_.mem_read(x[2], n)) if n else b""
                enc = _b64.b64encode(raw)
                if len(enc) < x[1]:
                    uc_.mem_write(x[0], enc + b"\\x00")
                    ret = x[0]
                else:
                    ret = 0
            elif name == "av_base64_decode":
                # (uint8_t *out, const char *in, int out_size)
                import base64 as _b64
                s = _cstr(x[1]).strip()
                s += b"=" * (-len(s) % 4)
                try:
                    raw = _b64.b64decode(s)
                except Exception:
                    raw = b""
                if not raw:
                    ret = -1
                elif len(raw) > x[2]:
                    ret = -1
                else:
                    uc_.mem_write(x[0], raw)
                    ret = len(raw)
            elif name == "av_hmac_alloc":
                ret = _hmac_alloc(x[0])
            elif name == "av_hmac_init":
                ret = _hmac_init(x[0], bytes(uc_.mem_read(x[1], x[2])) if x[2] else b"")
            elif name == "av_hmac_update":
                if x[2]:
                    _hmac_update(x[0], bytes(uc_.mem_read(x[1], x[2])))
                ret = 0
            elif name == "av_hmac_final":
                d = _hmac_final(x[0])
                if d is None:
                    ret = 0
                else:
                    n = min(len(d), x[2])
                    uc_.mem_write(x[1], d[:n])
                    ret = n
            elif name == "av_hmac_free":
                _HMAC.pop(x[0], None)
                ret = 0
            else:
                ret = 0'''

assert src.count(OLD_TAIL) == 1, "tail anchor=%d" % src.count(OLD_TAIL)
src = src.replace(OLD_TAIL, NEW_TAIL)

# ── 2) 在 hook 定义之前插入 HMAC 状态机 ─────────────────────────────
OLD_ANCHOR = '''    def hook(uc_, address, size, ud):
        name = stubs.get(address) or ""'''
NEW_ANCHOR = '''    # FFmpeg AMF: AVHMACType -> hashlib 名
    _HMAC_TYPES = {0: "md5", 1: "sha1", 2: "sha224",
                   3: "sha256", 4: "sha384", 5: "sha512"}
    _HMAC = {}          # ctxptr -> {"type": int, "key": bytes, "buf": bytearray}
    _hmac_next = [HEAP_BASE + HEAP_SIZE - 0x4000]

    def _hmac_alloc(typ):
        import hashlib
        if int(typ) not in _HMAC_TYPES:
            return 0
        p = _hmac_next[0]
        _hmac_next[0] += 0x100
        _HMAC[p] = {"type": int(typ), "key": b"", "buf": bytearray()}
        _ = hashlib            # 只为确认依赖可用
        return p

    def _hmac_init(ptr, key):
        st = _HMAC.get(ptr)
        if st is None:
            return -1
        st["key"] = key
        st["buf"] = bytearray()
        return 0

    def _hmac_update(ptr, data):
        st = _HMAC.get(ptr)
        if st is not None:
            st["buf"].extend(data)

    def _hmac_final(ptr):
        import hashlib
        import hmac as _h
        st = _HMAC.get(ptr)
        if st is None:
            return None
        algo = _HMAC_TYPES.get(st["type"])
        if not algo:
            return None
        return _h.new(st["key"], bytes(st["buf"]), algo).digest()

    def hook(uc_, address, size, ud):
        name = stubs.get(address) or ""'''

assert src.count(OLD_ANCHOR) == 1, "hook anchor=%d" % src.count(OLD_ANCHOR)
src = src.replace(OLD_ANCHOR, NEW_ANCHOR)

io.open(TARGET, "w", encoding="utf-8", newline="\n").write(src)
compile(src, TARGET, "exec")
print("ok")
