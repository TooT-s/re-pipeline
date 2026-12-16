# MCP & Skill Updates

Inventory and update the MCP servers, skills and plugins that are **actually live** on this machine.

## Where the panel is

- Left sidebar, "MCP & Skill Updates" (above the workspace list)
- A tab of the same name in the right sidebar (also reachable from a session-header button and the sidebar footer)

## How it decides whether something is outdated

Enumeration prefers the **real loading site** over the version registered in a panel:

1. `mcp-client` lines hand-written in the DSH profile's `cordis.patch.yml` — the market panel cannot see these, but they do run
2. Agent-host MCP configs (Claude Desktop/Code, Cursor, VS Code, Windsurf, Codex CLI, Gemini CLI)
3. Skill directories (`~/.dsh/skills`, workbuddy's skill dir, …)
4. Plugins (the profile's `node_modules` dependencies)

The local version is derived from **the entity the command actually points at**: `package.json`'s `version`, `dist-info` metadata, or the real output of `--version`. Upstream results are cached for 6 hours; anonymous GitHub quota is limited, so the audit runs serially and can be replayed.

Four states:

| State | Meaning |
|---|---|
| `current` | local matches upstream |
| `outdated` | upstream has a newer version; a runnable command is shown |
| `local-only` | exists only here (your own, or delisted) |
| `unknown` | upstream unreachable / source undetermined — honest uncertainty, not failure |

## One-click update

Only package-manager shapes can be run for you: `npm-global`, `uv-tool`, `npm-plugin`, `plugin-manager`, `skillhub-zip`. `link:` directories, bare binaries and rows with an undetermined source go to `manual` with the exact command to type — they are never silently skipped.

It is a **dry run by default**: you see what would execute, then confirm. Every action writes a receipt.

## Disable and uninstall

- **Disable**: MCP goes through the host's loader entry; skills and plugins write `enabled` back. The row leaves the live list and is treated as `local-only` next audit.
- **Uninstall**: for a skill this is a **rename-and-archive** (recoverable); for a plugin it is a real bundle uninstall. Irreversible, so the button is red.

## Skill source reverse lookup

Five sources, in order:

1. sidecar metadata in the skill directory
2. `SKILL.md` frontmatter
3. the workbuddy skill-market cache (`~/.workbuddy/.skill-list-cache.json`) — the only clue for 215 of 265 `local-only` rows
4. skills.sh candidate repositories, reading each body to compare
5. the host's web search

A candidate is compared with the local `SKILL.md`:

- **≥ 0.98** → "has the same document changed", safe to pin in one click
- **0.55 – 0.98** → "probably the same skill, but local is a modified version" — the button turns yellow and only expands a risk note; you must click "pin anyway"
- **< 0.55** → listed as a candidate, never pinned

Pinning stores both `_localSha` and `_upSha` in `upstreams.json`. Later audits compare fingerprints instead of guessing the source again, and the wording distinguishes "matches upstream" from "upstream unchanged, local is a branch of its own".

## Boundaries

- Auditing is **read-only**. Offline parts (version, path, fingerprint) do not run merely because the panel is open; the online audit is an explicit action, and while a singleton job runs the panel shows progress instead of "idle".
- A verdict resting on a replaced binary is the most expensive kind of error, so every row carries a `basis`: where the version was read, which endpoint answered.
- When in doubt, read the raw rows of `/api/dsh-auto-update/audit` rather than the panel summary. Summaries round; raw rows do not.
