---
description: 跑全量契约测试，逐项验证每个集成点是否仍然兼容；FAIL=0 才算兼容
---

# /pipeline-test — 契约测试

```bash
D:/python.exe scripts/pipeline_contract_test.py
```

可加 `--only <组名>` 跑单组：`dsh` / `hooks` / `lang_check` / `precommit` / `ocr` / `ledger` / `mcp` / `toolchain` / `bend` / `mutation` / `semgrep` / `100x` / `superpowers`。

## 判据

- **FAIL = 0 才算兼容。**
- **SKIP 必须在报告里列成「未生效」**，不得当成已通过。
- 任一组 FAIL → 该集成点已损坏，按台账 `rollback_command` 回滚。

## 覆盖的集成点

| 组 | 验什么 |
|---|---|
| dsh | 技能加载（dump-config 或有等价证据） |
| hooks | hooks.json 配置 + 插件 wired + **peer 依赖存在** + 坏代码被拦 + 好代码放行 + 坏负载不卡会话 |
| lang_check | `.py`/`.json`/`.js` 分别拒绝坏样例、接受好样例 |
| precommit | 配置存在 + CLI 在 PATH + git hook 已装 + 脏文件被拦 + 干净文件放行 |
| ocr | CLI 可用 + 对固定 diff 跑 review 输出非空（无 key 则 SKIP） |
| ledger | 脚本存在 + 全部规则 current（stale 即 FAIL） |
| mcp | 配置块数（活体调用需会话内另测） |
| toolchain | node/python/git/npm 版本 + node>=24.9.0 |
| bend / mutation / semgrep / 100x | 未装则 SKIP |

升级后必跑本命令；结果写进 `.dsh/pipeline-snapshots/changelog.md`。
