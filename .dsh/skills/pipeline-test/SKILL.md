---
name: pipeline-test
description: 跑全量契约测试，逐项验证流水线每个集成点（DSH 技能加载、superpowers bootstrap、层 1 hooks、层 2 pre-commit、ocr、semgrep、mutation、MCP、工具链）是否仍兼容；FAIL=0 才算兼容。升级前后、或怀疑某个闸门失效时使用。
---

# /pipeline-test — 契约测试（升级的判据）

跑 `scripts/pipeline_contract_test.py`，它是整条流水线的**唯一兼容判据**。

```powershell
cd <项目根>
$env:PYTHONIOENCODING='utf-8'
D:/python.exe scripts/pipeline_contract_test.py
```

## 判据（不许放宽）

- **FAIL = 0 才算兼容。** 有 FAIL 就不许升级、不许宣布流水线正常。
- **SKIP ≠ PASS。** 每个 SKIP 都必须在报告里写成「该层未生效 + 原因」，不得当成已通过。
- 脚本只依赖**退出码**与**固定入口**，不解析任何外部工具的输出格式（宪法 §6.7 第 6 条）。
  因此外部工具改版不会让判据假绿——只会让它 FAIL 或 SKIP。

## 单项调试

```powershell
D:/python.exe scripts/pipeline_contract_test.py --only hooks
D:/python.exe scripts/pipeline_contract_test.py --only precommit
D:/python.exe scripts/pipeline_contract_test.py --only dsh
```

## 双对照原则（宪法 §6.4 第 3 条）

每个「能拦截」的判据必须同时有：
- **阳性对照**：造一个坏输入，闸门必须失败（exit≠0）；
- **阴性对照**：造一个好输入，闸门必须放行（exit=0）。

只有阳性没有阴性的判据会把「工具坏了」误判成「拦截成功」。

## 与层 1 的关系（重要）

契约测试验证的是**脚本在孤立环境下的判别力**，不是**链路是否真的挂在会话上**。
hook 配置只在进程启动时读一次；改完 `~/.dsh/hooks.json` 或
`cordis.patch.yml` 里的 hooks 块后，**必须重启 harness**，否则
`hooks.*` 全绿也可能只是脚本级通过、会话级未接通。

同理：`mcp.live` 永远 SKIP——活体调用只能在会话内由模型实际调一个 MCP 工具来证明，
脚本代做不了。这一项必须由会话内实测补上，不得只看 SKIP。
