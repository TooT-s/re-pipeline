"""探针：bend.verdict 的四个分支是否都有判别力。

为什么必须做这个（§6.4-3 / 案例法第 2 条）：
  `bend.verdict` 我写好后只实测过「两臂都对」那一个分支。剩下三个分支
  （内核缺失 → SKIP、两臂都拒 → FAIL、两臂都过 → FAIL）从来没有执行过。
  没有执行过的分支不能算判据 —— 它可能永远返回 PASS，而我看不出来。

做法：把 `run()` 换成一个假实现，按剧本返回退出的码序列，然后直接调
`check_bend()`，读它记下的 (check_id, state)。真实内核此时在盘上，
所以「内核缺失」分支要靠替换 `bend_kernel_path()` 来驱动。

每臂两件事都要验：
  1. 状态对不对（该 SKIP 的没被记成 PASS，该 FAIL 的没被记成 PASS）；
  2. 证据里的人话对不对（FAIL 时必须说清是哪一臂坏了 —— 只说 exit=1
     的 FAIL 没法让人判断是内核坏了还是我们调坏了）。
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import pipeline_contract_test as pct  # noqa: E402

PASS = FAIL = 0
fails: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        fails.append(f"{name}: {detail}")
        print(f"  [FAIL] {name}  {detail}")


def drive(rc_by_args: dict[str, int], kernel_exists: bool = True,
          kernel_override: Path | None = None) -> tuple[dict[str, str], dict[str, str]]:
    """跑一次 check_bend()，返回 {check_id: state} 与 {check_id: detail}。"""
    real_run = pct.run
    real_kernel = pct.bend_kernel_path
    try:
        pct._results.clear()

        def fake_run(cmd, cwd=None, timeout=120, stdin_text=None, env_extra=None):
            # 只关心 --verdict 那两臂；其余（version / --check-only）统一成功。
            joined = " ".join(str(c) for c in cmd)
            for tag, rc in rc_by_args.items():
                if tag in joined:
                    return rc, f"<fake output for {tag}>"
            return 0, "<fake ok>"

        if kernel_override is not None:
            pct.bend_kernel_path = lambda: kernel_override
        elif not kernel_exists:
            pct.bend_kernel_path = lambda: Path("Z:/definitely/not/here/bendtt.exe")

        pct.run = fake_run
        pct.check_bend()
        states = {cid: st for cid, st, _ in pct._results}
        details = {cid: d for cid, _, d in pct._results}
        return states, details
    finally:
        pct.run = real_run
        pct.bend_kernel_path = real_kernel


def main() -> int:
    print("bend.verdict 分支判别力探针")

    # ── 分支 1：内核缺失 → 必须 SKIP，不得 PASS ─────────────────────────
    # 且理由里要说清「缺内核」而不是别的。这是「把真故障压成 SKIP」的
    # 反面用法：内核缺失**确实**是未验证（层 4 的 --verdict 形态没生效），
    # 不是故障，所以 SKIP 是对的；但绝不能是 PASS。
    print("\n[分支1] 内核缺失")
    st, dt = drive({}, kernel_exists=False)
    check("状态是 SKIP", st.get("bend.verdict") == "SKIP",
          f"got {st.get('bend.verdict')}")
    check("理由点名缺内核", "内核" in dt.get("bend.verdict", ""),
          f"got {dt.get('bend.verdict', '')[:80]}")

    # ── 分支 2：两臂都对 → PASS（这是唯一实测过的分支）──────────────────
    print("\n[分支2] 两臂都对")
    st, dt = drive({"add_comm.bend": 0, "impossible.bend": 1})
    check("状态是 PASS", st.get("bend.verdict") == "PASS",
          f"got {st.get('bend.verdict')} :: {dt.get('bend.verdict', '')[:90]}")

    # ── 分支 3：两臂都拒 → FAIL（内核只会 reject，无判别力）──────────────
    # 这是最容易漏的一种坏内核：一个「永远 SOME PROOFS FAIL」的内核看起来
    # 很严格，实际上层 4 什么都证明不了。
    print("\n[分支3] 两臂都拒")
    st, dt = drive({"add_comm.bend": 1, "impossible.bend": 1})
    check("状态是 FAIL", st.get("bend.verdict") == "FAIL",
          f"got {st.get('bend.verdict')}")
    check("理由指出只会 reject", "reject" in dt.get("bend.verdict", ""),
          f"got {dt.get('bend.verdict', '')[:90]}")

    # ── 分支 4：两臂都过 → FAIL（内核只会 accept，层 4 无判别力）──────────
    print("\n[分支4] 两臂都过")
    st, dt = drive({"add_comm.bend": 0, "impossible.bend": 0})
    check("状态是 FAIL", st.get("bend.verdict") == "FAIL",
          f"got {st.get('bend.verdict')}")
    check("理由指出无判别力", "判别力" in dt.get("bend.verdict", ""),
          f"got {dt.get('bend.verdict', '')[:90]}")

    # ── 分支 5：方向反了（真命题拒、假命题过）→ FAIL ────────────────────
    print("\n[分支5] 方向反了")
    st, dt = drive({"add_comm.bend": 1, "impossible.bend": 0})
    check("状态是 FAIL", st.get("bend.verdict") == "FAIL",
          f"got {st.get('bend.verdict')}")

    # ── 交叉验证：真实内核下必须仍然 PASS（防止 fake 掩盖真问题）──────────
    print("\n[交叉] 真实内核（不打桩）")
    pct._results.clear()
    pct.check_bend()
    real = {cid: st for cid, st, _ in pct._results}
    check("真实内核下 bend.verdict = PASS",
          real.get("bend.verdict") == "PASS", f"got {real.get('bend.verdict')}")
    check("真实内核下 4 项无 FAIL",
          not any(v == "FAIL" for v in real.values()),
          f"got {real}")

    print(f"\n合计 {PASS + FAIL} 项：PASS {PASS} / FAIL {FAIL}")
    if fails:
        print("\n失败明细：")
        for f in fails:
            print(f"  - {f}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
