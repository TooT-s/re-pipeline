# WorkBuddy + DSH 清理执行记录

执行时间：2026-12-22 21:10 – 21:43
C: 可用空间：**21.03 GiB → 22.80 GiB**（本轮释放约 1.77 GiB）
更早一轮（uv/npm/pnpm 缓存）另释放 19.08 GiB，起始 1.99 GiB

---

## 一、WorkBuddy A 区纯垃圾：17 项全部删除，1,541.4 MB

| MB | 项目 |
|---|---|
| 447.4 | `@genieworkbuddy-desktop-updater\installer.exe`（5.12.2 残留） |
| 416.2 | `binaries\python\versions\3.13.12.old.32940` |
| 254.1 | `logs\network-failover.old.jsonl` |
| 159.3 | `binaries\node\versions\18.20.4` |
| 132.2 | `plugins\cache` |
| 24.7 | `cache` |
| 20.0 | `logs\renderer.old.log` |
| 18.7 | `app\session\Code Cache` |
| 17.4 | `changes-detail` |
| 15.5 | `app\CodeCache` |
| 10.0 | `logs\daemon.old.log` |
| 8.0 | `app\session\Cache` |
| 5.9 | `traces` |
| 5.0 | `logs\main.old.log` |
| 3.7 | `app\Crashpad` |
| 1.6 | `shell-snapshots` |
| 1.6 | `app\session\GPUCache` |

结果：**17/17 成功，0 失败**，实测释放 1,560.5 MB。
现役版本完好：`python\versions\current` = 3.13.12、`node\versions\current` = 22.23.4-6、
`plugins\marketplaces`、`workbuddy.db`、`projects` 均存在。
`WorkBuddyUpdateService`（pid 6476）在运行状态下直接删除成功，未需停服务。

---

## 二、DSH 归档会话：1,075 个删除，230.6 MB

### 归档机制定位
DSH 的归档状态存于 **`C:\Users\20484\.dsh\storages\workspace.json`**：
- `global.archivedSessionIds` —— 归档会话 id 列表（原 **1,099** 个）
- `global.pinnedSessionIds` —— 置顶（0 个）
- `tables.workspaces.<id>.sessionIds` —— 工作区登记的会话（254 个）

会话正文路径：`C:\Users\20484\.dsh\sessions\--<工作区>--\<session-id>\session.v4.jsonl.zstd`
每个会话目录只有一个 zstd 压缩文件，**没有独立元数据文件**说明归档状态。

### 执行结果
| 指标 | 前 | 后 |
|---|---|---|
| 归档会话数 | 1,099 | **24** |
| DSH 会话目录 | 2,779（914.6 MB） | **1,704（684.2 MB）** |
| projcache 投影 | 2,809 | 1,734 |
| 工作区 sessionIds | 254 | 70（移除 184） |

- 删除 **1,075 个**，释放 **230.6 MB**，0 失败，耗时 1 秒
- 同步删除 `storages\session_projcache\sessions\` 下对应的 1,075 个投影文件
- 状态文件已备份：`workspace.json.bak-archpurge-20261222-214139`
- 一致性校验：`archivedSessionIds` 中**无任何**在盘上找不到目录的悬空 id

### 保留的 24 个（2 小时内活跃，防打断）
- 18 个 `mnemon-task-v1-*` / `mnemon-review-v1-*` / `mnemon-review-owner-v1-*`（20:45–20:51 写入）
- 2 个会话 `session-9e602829-*`、`session-f5fcf54e-*`
- 合计仅约 1 MB

---

## 三、WorkBuddy 归档/已删会话：88 个删除，47.39 MB

### 两侧「归档」的真实含义不同
- **DSH**：`archivedSessionIds` 列表，真正的归档机制
- **WorkBuddy**：只有 1 条 `sessions.status='archived'`，无其他归档机制（已 grep 确认无 `archivedSessionIds` / `archived` 相关列）

`workbuddy.db` 的 `deleted_at` 有三种取值：
- `NULL` 167 条 —— 正常未删
- **`-1` 93 条** —— 哨兵值，**不是真删除**
- `> 0` 138 条 —— 真软删除（时间戳，2026-07-02 ~ 2026-12-14）

### 执行结果
删除口径为「`status='archived'` 的正文」∪「`deleted_at>0` 且正文仍在盘的」= **88 个**：

| 指标 | 前 | 后 |
|---|---|---|
| `.jsonl` 正文 | 253 个 / 391.98 MB | **171 个 / 346.86 MB** |
| `sessions` 行数 | 398 | **310** |
| `status='archived'` | 1 | **0** |
| `deleted_at>0` | 138 | **51** |

- 删除 **88/88** 成功，释放 **47.39 MB**
- 同步清理同名 `tool-results\` 目录、`.txt`、`.acp-session.json`
- 引用表清理：`session_usage` 移除 2 行
- 数据库备份：`workbuddy.db.bak-archpurge-20261222-214214`
- `PRAGMA integrity_check` = **ok**，`foreign_key_check` 无违规

删除的唯一一条 `status='archived'`：
- id `231f4333-b8d7-46d9-827d-ea7797749552`
- 「安装并验证 browser-act-skill-forge 技能」，2026-07-15，1.20 MB

### 未删的部分
- **51 条** `deleted_at>0` 但正文早已不在盘上的行（只剩元数据）
- **145 个**会话在数据库有记录但盘上无正文（元数据幸存，属正常）
- **6 个 `agent-*.jsonl`**：名字像孤儿，实测都在 `<session>\subagents\` 下，
  父会话正文全部存在（`0e8bedde-*`、`5166ddba-*`、`5c2ccdce-*`、`5619ad29-*`、`22e94ffb-*`），
  **是活会话的子代理记录，不能删**
- **36 个空的项目目录**（0 字节，多为已删会话的残留）

---

## 四、本轮总计

| 项目 | 释放 |
|---|---|
| WorkBuddy A 区 | 1,541.4 MB |
| DSH 归档会话 | 230.6 MB |
| WorkBuddy 归档/已删会话 | 47.39 MB |
| **合计** | **约 1,819 MB（1.78 GiB）** |

磁盘：C: **22.80 GiB 可用 / 560.0 GB**（使用率 96.0%，起始 1.99 GiB / 99.6%）

### 三份备份位置（确认无误后可删）
```
C:\Users\20484\.dsh\storages\workspace.json.bak-archpurge-20261222-214139
C:\Users\20484\.workbuddy\workbuddy.db.bak-archpurge-20261222-214214
```

### 剩余可清理（未动，需确认）
| 体积 | 项目 |
|---|---|
| 2,595 MB | `binaries\python\envs` 的 default(1523) + cad(1072) |
| 858 MB | `WorkBuddy\` 会话工作区（13 个大文件占 721 MB） |
| 325 MB | WorkBuddy 未删但 2026-10 前无活动的会话正文 |
| 171 MB | WorkBuddy 其余活跃会话正文 |
| 165 MB | `storages\session_projcache` |
| 47 MB | 上面 51 条只剩元数据的软删除行对应空间已不存在 |
