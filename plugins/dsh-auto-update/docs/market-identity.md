# 市场身份：slug 不是唯一键

这篇文档只讲一件事：**为什么「按 slug 查有没有更新」在 SkillHub 上会给出错误答案，以及现在是怎么修的。**

## 1. 问题

SkillHub 上同一个 `slug` 可以被多个 namespace 各发一份，版本互不相同。
详情端点与下载端点只传 slug 时，由**服务端挑一个**返回，调用方无法决定是哪一个。

2026-12-10 用本机 19 个带市场 sidecar 的 skill 逐个实测：**5 个是歧义的**。

| slug | 裸 slug 落到 | 该身份版本 | 其它身份 |
|---|---|---|---|
| `agent-browser` | `@clawhub_rez0` | 1.0.0 | `@org-b6kzcl68`=**1.0.4**、`@user_300c6c83`=1.0.1 等共 7 个 |
| `file-organizer` | `@user_e4ae361c` | 1.0.1 | `@user_65dc9f28`=**2.0.0** |
| `unclecheng-reduce-ai-perception-v2` | `@user_ab5ae6ee` | 1.0.7 | `@user_814dbe54`=**4.1.0** |
| `aihot` | `@clawhub_kkkkhazix` | 0.1.1 | `@user_59e3ee74`=1.0.0 |
| `thesis-tutor` | `@user_e62481f0` | 4.1.3 | `@org-0ll53pt7`=1.0.0 |

后果分两种，**都真实发生过**：

- **假阴性（危险）**：本地是 1.0.0，裸 slug 也回 1.0.0 → 报 `current`。
  而 `@org-b6kzcl68` 已经有 1.0.4 了。修之前 `agent-browser` 就是这样被漏掉的。
- **装错人**：判定为 `outdated` 后按 slug 下载，服务端可能给的是另一个发布者的包，
  于是「更新成功」实际上是把本地换成了别人的实现。

本地 sidecar 救不了：**19 个 sidecar 一个都没有 `namespace` / `canonicalName` 字段**，
只有 `slug` / `version` / `installedAt` 之类。所以身份不能从本地读，只能反推。

## 2. 端点事实（都带阴性对照测过）

| 操作 | 端点 | namespace 怎么传 | 不存在的 namespace |
|---|---|---|---|
| 详情 | `GET /api/v1/skills/<slug>` | `?namespace=@handle`（`ns` 是别名） | **404**，不静默回落 |
| 下载 | `GET /api/v1/download?slug=<slug>` | `&namespace=@handle` | **404** |

几个坑，全部实测：

- `?owner=` 被**静默忽略**，照样回默认记录 —— 参数名写错不报错，只在阴性对照下暴露。
- 值里带 `/slug`（即 canonicalName 原样传入）→ **400**。只吃 `@handle` 或 `handle`。
- 大小写不敏感，`@` 可省：`user_x` / `@USER_X` 都解析到同一记录。
- 带 namespace 的下载**真的给不同字节**（sha256 不同），不是同一份重发。

## 3. 现在的做法

`lib/update.js` 的 `resolveSkillIdentity()`，四级策略，每级都记录依据：

| 依据 (`by`) | 触发条件 | 可信度 |
|---|---|---|
| `sidecar` | sidecar 有 `namespace`（dsh-auto-update 装过一次后会有） | 确认 |
| `sole` | 搜索枚举出恰好 1 个身份 | 确认 |
| `version-match` | 多个身份，但**恰好一个**版本与本地相同 | 推断（note 里写明） |
| `bare-owner` | 搜索枚举不到，用详情响应自带的 `namespace.canonicalName` | 服务端默认，未确认唯一 |

**枚举不出多个身份时的分支很关键**：`skill-check` 详情 200（`@clawhub_linchuncheng`），
但按 slug 搜索 `exact=0`。这种情况不能把 namespace 留成 `null` 就算了 ——
那就等于下一轮又退化回「服务端挑一个」。现在改成用详情响应的 owner 补上，
并明确标注「服务端默认，搜索未枚举到，无法确认是否唯一」。

### 歧义且无法反推时：报 `unknown`，不报 `current`

这一条是修复的核心。旧代码：

```js
if (cmpHub >= 0) return out('current', latest, null, null)   // 有歧义时这是假阴性
```

现在的处理：逐个身份查一遍版本，

- **所有**身份都不高于本地 → 可以确定没更新，报 `current`（note 列出逐身份的比对结果）
- **任一**身份更高 → 报 `unknown` + `remedy.auto: 'never'`，note 列出全部身份版本，
  让用户先指定 namespace。因为「不知道该装谁」时自动装是最坏的选择。

## 4. 搜索分页：`pageSize` + `page`，不是 `limit`

同一轮实测把旧注释里「不承诺条数」纠正了：

| 参数 | 实际行为 |
|---|---|
| `limit` / `offset` / `size` | **全部被忽略**，恒回 20 条 |
| `pageSize` | 真参数，区间 **1..100**；101/120/200 → **HTTP 400**（不是静默截断） |
| `page` | 真参数，1 基；`0` / `-1` → 400；超末页 → 200 + 0 条 |

翻页确认换内容：`keyword=pdf` total=6309，`pageSize=100` 时 page1=100、page2=100、
重叠仅 1 条，page64=9 条。

`skillhubSearch()` 现在接受 `pageSize` / `page`，先把 `pageSize` 夹到 1..100
（避免把自己造成的 400 当成网络故障），并回报 `hasMore` / `remaining`。

## 5. 下载的身份校验

`installSkillFromHub()` 拿 `namespace` 去下载，并核对**包内 `SKILL.md` 自己声明的 version**
与要求的 version 是否一致。不一致就在改动本地目录之前失败：

> 下到的包自己声明 version=X，与要求的 Y 不符 …… 未改动本地目录

这道守卫的价值：slug 歧义时服务端可能给另一个身份，而覆盖安装会盖掉用户对 `SKILL.md`
的手改（只剩一份 `.bak-autoupdate`）。歧义场景下宁可失败。

安装成功后会把 `namespace` 写进 sidecar（`_skillhub_meta.json`），
下一次审计起就走 `by='sidecar'` 精确寻址，不再依赖推断。

## 6. 已知边界

1. **`version-match` 反推不是证明**。两个 namespace 发同一版本时判不出来（走 `unknown`）；
   本地版本被人手改过之后也可能反推错。所以 `by` 必须报给用户。
2. **搜索端点不能用来判定存在性**。`skill-creator-king` 详情 404（确实下架了），
   `skill-check` 详情 200 但搜索 `exact=0`。要问「在不在」只能用详情端点。
3. **`skill-creator-king` 目前的结论是 `local-only`**（市场已无此条目），
   这不是漏检，是正确结论。
4. 修复只对新装/新审计的条目逐步生效：`sidecar` 里的 `namespace` 要在
   dsh-auto-update 装过一次之后才会出现。之前的 19 个条目靠 `version-match` / `bare-owner` 推断。

## 7. 判据

`tmp/gate_auto_update.mjs` 第 13、14 节，共 22 条新用例，全部有阳性 + 阴性对照。
关键几条：

- 「裸 slug 命中的不是版本最高的那个」—— 这条失败说明上游改了行为，需要重标基线
- 「不存在的 namespace → not-found，不静默回落」
- 「歧义且反推不出 → unknown，不报 current」（核心回归点）
- 「歧义时 latest 取的是**最高**身份版本，不是最低」（方向回归点，首版写反过）

三个判据都做过变异测试：把修复回退后对应用例确实变红，不是永远为真。
