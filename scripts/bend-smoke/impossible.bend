# 阴性对照：整份文件只包含一条**必然为假**的断言。
#
# 目的不是「让 bend 报错」，而是「让 bend 因**不可证**而报错」——所以下面
# 没有未定义名字、没有语法错、没有缺 import，语法上完全合法，只是命题为假。
#
# 判据（scripts/pipeline_contract_test.py 的 bend.* 组）：
#   正面样本 scripts/bend-smoke/add_comm.bend     -> exit 0 + "{==}"
#   负面样本 本文件                                -> exit 1 + "SOME PROOFS FAIL"
# 两条同时成立，才证明层 4 真的有判别力；只测正面样本是摆设测试（§6.7-1）。
#
#   bend scripts/bend-smoke/impossible.bend
#   -> SOME PROOFS FAIL  (exit 1)

import Base

type N is Data:
  Z{}
  S{p: N}

# 两个不同构造子相等 —— 在构造子理论里直接不可证。
law impossible:
  {Z{} == S{Z{}} : N}

def impossible():
  {==}
