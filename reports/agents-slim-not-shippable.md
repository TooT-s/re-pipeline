# 为什么我**没有**把 AGENTS.slim.md 换成 AGENTS.md（差一点造成的事故）

写于 2026-12-20 00:10。这条记录存在的唯一理由：**替换动作已经做过一次，而且险些就这么留在盘上。**

## 发生了什么

分类与精简的产物 `AGENTS.slim.md`（8,892 字符，比原文 29,044 字符少 69.4%）看起来达标了：
无死链、8 项必需操作事实齐全、7 份证据文档都有指针、`gate_manifest_check` 在它上面仍是 11/0。

于是我执行了替换，准备验收：

```
cp AGENTS.md tmp/agent-text-audit/AGENTS.full.bak
cp tmp/agent-text-audit/AGENTS.slim.md AGENTS.md
```

**系统随即把新的 AGENTS.md 当作工作区规则注入到本会话**，我因此第一次**从读者视角**看到了它。
那一屏里立刻暴露出三类缺陷，全都不是「内容取舍」问题，而是**生成工艺**问题：

### 1. 分类器的旁注被当成正文发布了

```
- MCP clients time out well under a minute; run any crawl whose eta_seconds exceeds ~60 s
  as a background CLI job." Cite a measurement or drop the 2382/25/131.4 s numbers.
- Crawls that finish in seconds are fine over MCP." Drop the unverified sample.
- Keep as-is; it is a section header, not a rule.
- 加 gate 的边际成本由所有人承担…
```

`" Cite a measurement or drop …` / `" Drop the unverified sample.` / `Keep as-is; …` 这些
**是分类员写给我看的批注**，不是给未来 agent 的指令。精简脚本把它们原样拼进了正文。
一条「规则」如果写成 `Drop the unverified sample.`，未来的 agent 会把它当成一条真规则去执行。

### 2. 标题被降级成 bullet，表格被拍平

原文的 `### 0.7 门禁：按需跑` 变成了 `- 0.7 门禁：按需跑（详见 …）`；
`| 命令 | 跑什么 | 耗时 |` 五行表格变成 5 条 `- | … | … |` 的 bullet。
新读者看不出哪一段是命令表，哪一段是规则。

### 3. 同一件事被两条 bullet 重复说

```
- 已知产品缺陷：refs-from 返回裸 int …
- 已知未被强制：… cmd_so 不校验 sha256 …
- 同上（与 §0.3 重复）：先 verify 这一条目前靠人 …
```

最后一条**自认**与前文重复 —— 因为分类时把同一条原文在两个小节各保留了一份改写。

## 为什么这件事比它看起来严重

这个整轮工作的主题就是**「散文声称了一件没发生的事」**。
如果我把自己生成的、带着分类批注的文件留在 `AGENTS.md` 的位置上，我就做成了同一件事的**最坏版本**：
一份看起来是工作区规则、实际混着「帮我删掉这段话」这类指令的文本，而且它会进每一个未来的会话。

**而且没有任何既有判据能拦住它。** 替换后我跑的检查：
- `gate_manifest_check` → PASS 11/0（它只看目录/命令，不看正文措辞）
- `gate_doc_references` → 通过（没有死链）
- 8 项必需事实 → 齐全

**全部为绿。** 这三类缺陷一条都没被现有判据覆盖。拦住它的是「把注入的文本读一遍」——
一次人工阅读，不是自动化。

## 处置

1. **已回退**：`AGENTS.md` 恢复为原文（`git status` 干净，29,044 字符 / 39,745 字节）。
2. **`AGENTS.slim.md` 保留为草稿**，明确标注不可直接替换。
3. 位置：`tmp/agent-text-audit/AGENTS.slim.md`（草稿）与 `tmp/agent-text-audit/AGENTS.full.bak`（回退源）。

## 要真正发出去，还缺三道判据（都还没写）

| 判据 | 抓什么 |
|---|---|
| **S1** 不得含分类批注 | 扫 `Cite a |Drop the |Keep as-is|Keep the lesson|Rewrite the|The pointer is` 这类以 `"` 开头的批注尾巴 |
| **S2** 标题保持层级 | 原文的 `###` 必须在精简版里仍是标题，不能变成 bullet |
| **S3** 表格保持表格 | 原文的表格块必须在精简版里仍是表格 |
| **S4** 无自认重复 | 不得出现「同上」「与 §x 重复」这类条目 —— 它说明分类时留下了两份 |

在 S1–S4 变绿之前，**替换动作不算完成**，本文件即为凭证。

## 一句更硬的教训

我这一轮一共在自己的判据上错了 13 次（R30–R73）。前 12 次都是**判据太松所以误报/漏报**；
这次不一样：**判据全绿，产物是坏的。**

自动化能证明「我说的那几条成立」，不能证明「这份文件可以给人读」。
最后一个动作必须是人读一遍 —— 而这次它恰好因为我替换了文件、系统把新文件注入了上下文，
才被读到。这个巧合不该是流程的一部分。
