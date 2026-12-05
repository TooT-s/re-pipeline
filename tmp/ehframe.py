# -*- coding: utf-8 -*-
"""从 .eh_frame_hdr 的二分查找表恢复全部函数起点（被 strip 的静态函数也能拿到）。

.eh_frame_hdr 布局（version 1 + eh_frame_ptr_enc=sdata4 + fde_count_enc=udata4
+ table_enc=datarel|sdata4 时）:
  [0]=version(1) [1]=eh_frame_ptr_enc [2]=fde_count_enc [3]=table_enc
  [4..7]=eh_frame_ptr  [8..11]=fde_count  [12..]=每项 8 字节 (init_loc, fde_addr)
两者都是带符号 32 位、相对于 .eh_frame_hdr 起始的偏移。
"""
import io
import struct
import sys

from elftools.elf.elffile import ELFFile


def recover(path):
    f = io.open(path, "rb")
    e = ELFFile(f)
    hdr = e.get_section_by_name(".eh_frame_hdr")
    if hdr is None:
        return None
    data = hdr.data()
    if len(data) < 12 or data[0] != 1:
        return None
    enc_p, enc_c, enc_t = data[1], data[2], data[3]
    base = hdr["sh_addr"]
    count = struct.unpack_from("<I", data, 8)[0]
    if count == 0 or count > 200000:
        return None
    starts = []
    off = 12
    for _ in range(count):
        if off + 8 > len(data):
            break
        a, _b = struct.unpack_from("<ii", data, off)
        starts.append(base + a)
        off += 8
    return sorted(set(starts))


def main():
    p = sys.argv[1]
    starts = recover(p)
    if starts is None:
        print("no .eh_frame_hdr")
        return 1
    print("recovered %d function starts, first %s last %s"
          % (len(starts), hex(starts[0]), hex(starts[-1])))
    # 与 .dynsym 对照
    f = io.open(p, "rb")
    e = ELFFile(f)
    ds = e.get_section_by_name(".dynsym")
    dyn = set()
    for s in ds.iter_symbols():
        if s["st_info"]["type"] == "STT_FUNC" and s["st_value"]:
            dyn.add(s["st_value"])
    extra = [x for x in starts if x not in dyn]
    print("dynsym funcs %d, eh_frame-only %d" % (len(dyn), len(extra)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
