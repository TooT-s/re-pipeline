# -*- coding: utf-8 -*-
import io

p = r"ops/ida-lib.py"
s = io.open(p, encoding="utf-8", newline="").read()

OLD = '''    evaluate(ev, args.mode, payload, out_dir=args.out if args.mode == "batch" else None)

    if args.mode == "batch" and args.out and not payload.get("fatal"):
        summary = {k: v for k, v in payload.items() if k != "functions"}
        summary["output_dir"] = args.out
        try:
            with io.open(os.path.join(args.out, "_summary.json"), "w",
                         encoding="utf-8") as fh:
                json.dump(summary, fh, ensure_ascii=False, indent=2)
            print("wrote %s (%s functions, %s chars)"
                  % (args.out, payload.get("decompiled"),
                     payload.get("chars")), file=sys.stderr)
        except Exception as exc:
            print("summary write failed: %s" % exc, file=sys.stderr)
        if not args.envelope:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
    elif args.out and args.mode != "batch":'''

NEW = '''    # ── 先落盘, 再评断 ────────────────────────────────────────────────────
    # evaluate() 里 batch 分支有一条 `assert_file(_summary.json)`。如果先评断
    # 后落盘, 那条断言必然 unknown（实测 obs='missing: ..._summary.json'），
    # 整个信封被判 partial —— 而文件其实**紧接着就写出来了**。
    # 判据必须看着已存在的产物说话, 所以顺序不能反。
    summary = None
    if args.mode == "batch" and args.out and not payload.get("fatal"):
        summary = {k: v for k, v in payload.items() if k != "functions"}
        summary["output_dir"] = args.out
        try:
            with io.open(os.path.join(args.out, "_summary.json"), "w",
                         encoding="utf-8") as fh:
                json.dump(summary, fh, ensure_ascii=False, indent=2)
        except Exception as exc:
            print("summary write failed: %s" % exc, file=sys.stderr)

    evaluate(ev, args.mode, payload, out_dir=args.out if args.mode == "batch" else None)

    if summary is not None:
        print("wrote %s (%s functions, %s chars)"
              % (args.out, payload.get("decompiled"),
                 payload.get("chars")), file=sys.stderr)
        if not args.envelope:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
    elif args.out and args.mode != "batch":'''

assert OLD in s, "order block not found"
s = s.replace(OLD, NEW, 1)
io.open(p, "w", encoding="utf-8", newline="").write(s)
print("patched, bytes:", len(s))
