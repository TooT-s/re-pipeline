# WorkBuddy 垃圾与历史会话扫描清单

扫描时间：2026-12-22 20:44 (Asia/Shanghai)
总计占用：**6.96 GiB**（三个位置合计）
运行状态：`WorkBuddyUpdateService` pid 6476 在跑，主程序 WorkBuddy.exe **未运行**
安装版本：**5.13.1**（`C:\Program Files\WorkBuddy`，2648.8 MB）

---

## 位置总览

| 路径 | 体积 | 文件数 | 性质 |
|---|---|---|---|
| `C:\Users\20484\.workbuddy` | **5,622.32 MB** | 127,885 | 主数据目录 |
| `C:\Users\20484\WorkBuddy` | **858.28 MB** | 1,925 | 会话工作区（182 目录） |
| `C:\Users\20484\AppData\Local\@genieworkbuddy-desktop-updater` | **447.45 MB** | 1 | 更新器残留 |
| `C:\Program Files\WorkBuddy` | 2,648.8 MB | — | 程序本体（非垃圾） |
| `C:\Users\20484\AppData\Local\WorkBuddy` | 3.00 MB | 3 | 日志 |
| `C:\Users\20484\AppData\Roaming\WorkBuddy` | 0.00 MB | 0 | 空 |
| `C:\Users\20484\.workbuddy-key-fallback` | 0.00 MB | 1 | 密钥回退标记 |
| `C:\ProgramData\WorkBuddy` | 0.01 MB | 10 | 配置 |

`.workbuddy` 下**没有回收站目录**（无 `.trash` / `trash` / `.recycle`），删除没有第二道保险。

---

## A 区：纯垃圾（零风险，共 1541.41 MB）

| 体积 | 项目 | 依据 |
|---|---|---|
| 447.45 MB | 更新器残留 `installer.exe` **5.12.2** | 已装 5.13.1，文件写于 2026-12-01 |
| 416.16 MB | 旧 Python `3.13.12.old.32940` | `versions/current` 指向 `3.13.12`，旧备份写于 2026-09-05 |
| 289.10 MB | `logs/*.old.*` 四个旧日志 | 见下方明细，最早 2026-10-28 后未再写 |
| 159.34 MB | 旧 Node **18.20.4** | `node/versions/current` 指向 `22.23.4-6` |
| 132.22 MB | `plugins/cache` | `plugins/marketplaces` 才是实装内容 |
| 24.70 MB | `cache` | 应用缓存（74 json + 4 cjs） |
| 18.75 MB | `app/session/Code Cache` | Electron 可再生 |
| 17.42 MB | `changes-detail` | 变更明细 json |
| 15.53 MB | `app/CodeCache` | Electron 可再生 |
| 7.96 MB | `app/session/Cache` | Electron 可再生 |
| 5.90 MB | `traces` | 追踪记录（19 个 jsonl，2026-11-26~12-02） |
| 3.69 MB | `app/Crashpad` | 崩溃转储 |
| 1.64 MB | `shell-snapshots` | 367 个 .sh 快照 |
| 1.57 MB | `app/session/GPUCache` | Electron 可再生 |

### logs/*.old.* 明细

| 体积 | 文件 | 最后写入 |
|---|---|---|
| 254.10 MB | `network-failover.old.jsonl` | 2026-10-28 |
| 20.00 MB | `renderer.old.log` | 2026-12-10 |
| 10.00 MB | `daemon.old.log` | 2026-12-22 |
| 5.00 MB | `main.old.log` | 2026-12-02 |

---

## B 区：历史会话正文（391.98 MB / 253 个 .jsonl）

位置：`C:\Users\20484\.workbuddy\projects\<项目目录>\<session-id>.jsonl`

### 按月分布（按会话最后活动时间）

| 月份 | 会话数 | 体积 |
|---|---|---|
| 2026-06 | 6 | 1.28 MB |
| 2026-07 | **174** | **254.55 MB** |
| 2026-08 | 22 | 36.52 MB |
| 2026-09 | 13 | 29.73 MB |
| 2026-10 | 22 | 49.32 MB |
| 2026-11 | 10 | 11.31 MB |
| 2026-12 | 6 | 9.26 MB |

### 三种可回收口径

| 口径 | 会话数 | 体积 |
|---|---|---|
| **已在界面里删过、正文却还留着**（`sessions.deleted_at > 0`） | 87 | **46.19 MB** |
| **未删但 2026-10-01 后无活动** | 136 | **277.74 MB** |
| 两者合计（不重叠） | — | **323.93 MB** |
| 最近活跃、建议保留 | 30 | 68.05 MB |

### 你已删除但正文仍在的（前 10 大）

| 体积 | 日期 | 标题 |
|---|---|---|
| 9.18 MB | 2026-07-21 | 搜索 find-skills 相关内容 |
| 5.65 MB | 2026-07-19 | 启动v55迭代逼近梵高星月夜 |
| 4.34 MB | 2026-07-14 | 修复鸣潮脚本刷4C未点单人挑战报错 |
| 3.55 MB | 2026-07-15 | 运用CAD完成制图项目任务 |
| 3.37 MB | 2026-09-06 | 分析对比论文写作优化skill |
| 2.78 MB | 2026-07-27 | 绕过菜鸟云加密并激活卡密APP |
| 2.54 MB | 2026-07-11 | 排查鸣潮脚本残像聚落挑战卡住问题 |
| 2.02 MB | 2026-07-15 | 运用CAD技能完成制图项目任务 |
| 1.98 MB | 2026-07-15 | 运用CADskill完成所有任务 |
| 1.73 MB | 2026-07-20 | 登录华医网账号并选择密码登录 |

### 数据库侧事实

- `sessions` 表 **398 行**，但盘上只有 **253 个 .jsonl** → **145 个会话只剩元数据**，正文已不在
- 软删除 **138 个**（其中 87 个正文仍在盘上，51 个正文已不在）
- `status` 分布：completed 368 / active 21 / terminated 3 / pending 3 / error 2 / archived 1
- `is_playground=1` 有 **376 个**（不是"垃圾"标记，只是会话类型，其中 231 个有正文）
- `projects` 下还有 **273 个 .txt**（21.43 MB）在 `<session>/tool-results/` 里，是工具输出快照，随会话一起产生
- `.jsonl` 总计 397.32 MB，`.txt` 21.43 MB，`.json` 16 个可忽略

---

## C 区：会话工作区 `C:\Users\20484\WorkBuddy`（858.28 MB / 182 目录）

### 13 个大文件占了 721.24 MB

| 体积 | 路径（相对 WorkBuddy\） | 性质 |
|---|---|---|
| 201.95 MB | `2026-12-13-23-27-03\dsh-log\session.v4.jsonl` | DSH 会话日志副本 |
| 177.42 MB | `2026-08-15-18-35-01\Claude-Code-Haha-0.5.4-win-x64.exe` | 下载的安装包 |
| 120.41 MB | `2026-08-15-18-35-01\opencode-desktop-win-x64.exe` | 下载的安装包 |
| 85.07 MB | `2026-09-16-01-56-57\_probe\faded 100% 还原.zip` | 会话产物 |
| 52.07 MB | `2026-08-15-18-35-01\Reasonix-windows-amd64-installer.exe` | 下载的安装包 |
| 33.04 MB | `2026-07-17-22-15-16\.mworks\ai\logs\debug-opencode-*.log` | 调试日志 |
| 10.17 MB | `2026-09-16-01-56-57\_probe\out2\faded 100% 还原 - 2026-May-31_9.wav` | 音频产物 |
| 9.86 MB | `2026-11-01-20-12-49\fix\transcoded-wallpaper-check` | 转换产物 |
| 6.85 MB | `2026-10-13-03-05-24\setup_probe_test.exe` | 下载的安装包 |
| 6.85 MB | `2026-10-13-03-05-24\Claude_Setup_copy.exe` | 下载的安装包 |
| 6.24 MB | `2026-08-05-01-32-57\transcripts\学生学习页面.wav` | 音频产物 |
| 6.02 MB | `2026-07-16-02-49-34\public\wasm\libredwg-web.wasm` | 项目文件 |
| 5.29 MB | `2026-12-22-16-33-40\generated-images\正装证件照.png` | 生成图片 |

### 按最后修改月份

| 月份 | 目录数 | 体积 |
|---|---|---|
| 2026-07 | 48 | 2.01 MB |
| 2026-08 | 10 | 0.00 MB |
| 2026-09 | 7 | 0.03 MB |
| 2026-10 | 96 | **619.65 MB** |
| 2026-11 | 10 | 15.90 MB |
| 2026-12 | 11 | 221.57 MB |

2026-10 之前的 65 个目录合计只有 **2.05 MB** —— 空壳多，删它们省不到空间。

---

## D 区：需你确认才能动（可能是现役数据）

| 体积 | 项目 | 判断依据 |
|---|---|---|
| **1,523.05 MB** | `binaries/python/envs/default` | 272 个包（vtk/scipy/cadquery/unicorn/pymupdf/ctranslate2），2026-07-15 后无写入 |
| **1,072.24 MB** | `binaries/python/envs/cad` | AutoCAD/CAD 相关，2026-07-15 后无写入 |
| 170.98 MB | `autocad-mcp`（含自带 .venv） | 内含 297 个硬链接文件 |
| 153.91 MB | `blobs` | 334 张图片（png 236 / jpg 98） |
| 114.52 MB | `binaries/python/envs/paper` | 2026-09-05 后无写入 |
| 97.81 MB | `connectors-marketplace-sources` | 9,296 文件，无 .git |
| 84.62 MB | `ima-file-viewer` | open-office/open-note/open-md 等 |
| 50.53 MB | `connectors-marketplace` | 无 .git |
| 50.42 MB | `workspace` | json/flat/bin 混合 |
| 34.02 MB | `file-history` | 155 条目 / 2,178 文件，2026-06-25 ~ 12-15 |
| 33.27 MB | `text-to-cad-repo` | 19 文件（14 个 .sample），全是 2026-07-15 |
| 25.61 MB | `backups` | 1,649 文件（md 1,224 / yaml 138 / py 81） |

`cache` 与 `storage` 里对 `envs\(default|cad|paper)` 的引用命中数均为 **0** —— 没找到配置层面的绑定证据，但也不能证明它没被 skill 运行时按路径直接调用。

---

## 可回收空间汇总

| 组合 | 体积 |
|---|---|
| A 全部 | **1541.41 MB** |
| A + B（软删除+陈旧） | 1865.34 MB |
| A + B（全部 253 个 jsonl） | 1933.39 MB |
| **A + B + C（全部）** | **2792.55 MB ≈ 2.73 GiB** |
| A + B + C + D | ≈ 6.16 GiB |

磁盘现状：C: **21.07 GiB free / 560.0 GB**（使用率 96.2%）

---

## 删除前必须注意

1. **主程序未运行**，但 `WorkBuddyUpdateService`（pid 6476）在跑。删 `plugins/cache`、`app/*Cache` 前建议先停掉它。
2. **`.workbuddy` 内没有回收站**，删了就是删了。
3. **`app/session/` 下的 19 个条目**是当前 Electron 会话状态，只删 `Cache` / `Code Cache` / `GPUCache` 三类，`blob_storage` 与其余项不要动。
4. **B 区正文是 WorkBuddy 自己管理的数据**。直接删 `.jsonl` 会让对应会话在界面里打开后空白（元数据还在 `workbuddy.db` 里）。正确做法是在应用里删会话，或先把 `workbuddy.db` 备份。
5. **D 区两个 Python env 加起来 2.6 GB**，是本次最大单块，但它们是 CAD/vtk 系重型依赖，重装要下载 2.6 GB。如果不再用 CAD skill，这是最划算的一笔。
6. `autocad-mcp` 里有 297 个硬链接文件（`.venv` 内部），删除要看链接是否都在目录内 —— 本次未展开核实。
