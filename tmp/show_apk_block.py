# -*- coding: utf-8 -*-
"""打印 JebProbe.py 的 apk / manifest 分支，确认现有能力边界。"""
import io
import sys

P = r"C:\Users\20484\Documents\Default Project\ops\jebdriver\JebProbe.py"


def main():
    s = io.open(P, encoding="utf-8", errors="replace").read()
    for key in ('elif verb == "apk"', 'elif verb == "manifest"',
                "def _unpack_counts"):
        i = s.find(key)
        print("\n" + "=" * 70)
        print(key, "@", i)
        print("=" * 70)
        if i < 0:
            continue
        print(s[i:i + 1500])
    return 0


if __name__ == "__main__":
    sys.exit(main())
