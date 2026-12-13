# Marvis models for Codex CLI

Lets the Codex CLI (`codex`) run on the Marvis-hosted models — `deepseek-v4-pro-external`,
`main-auto`, `hy3`, `hy3-preview-agent`, `HY-Vision-2.0-instruct`, `hunyuan-turbos-vision`,
`venus-vision-llm` — alongside every native OpenAI model, without touching your existing
`~/.codex/config.toml`.

## Why a bridge at all

Two hard constraints force the shape of this thing:

1. **Codex 0.167 refuses `wire_api = "chat"`.** The literal error is
   `wire_api = "chat" is no longer supported.` / `How to fix: set wire_api = "responses"`.
   So a second provider must speak the **Responses** API.
2. **Marvis speaks `chat/completions`** (`https://yybadaccess.3g.qq.com/v1/chat/completions`,
   reached through the same `dsh-connect-marvis` credential/ticket path DSH uses).

`gateway.mjs` is that seam: it accepts `POST /v1/responses`, drives one Marvis stream, and
re-emits text / reasoning / tool calls as Responses SSE events. `translate.mjs` owns the
message and tool translation, `marvis.mjs` owns the cloud transport (with the plugin's cloud
modules **vendored** into `vendor/`, so this keeps working if the DSH plugin is updated,
moved, or uninstalled).

```
codex  --(--p marvis)-->  http://127.0.0.1:8865/v1/responses
                            └─ gateway.mjs ─ translate.mjs ─ marvis.mjs ─ vendor/cloud-*.js
                                 └─ https://yybadaccess.3g.qq.com/v1/chat/completions
```

## Install

```bash
node install.mjs                       # into ~/.codex
node install.mjs --codex-home <dir>    # or another Codex home
node install.mjs --dry-run             # show the file plan only
node install.mjs --autostart           # also start the bridge at login (hidden .vbs)
```

Back up `~/.codex/config.toml` first if you have not: install never writes it, but you want
something to diff against to prove that.

It writes, all under `%CODEX_HOME%`:

| path | role |
|---|---|
| `marvis-bridge/` | the runtime (gateway, translator, vendored cloud modules, launchers) |
| `model-catalog.json` | Codex's own 12 models **+** the 7 Marvis ones (merged, never replaced) |
| `marvis.config.toml` | a **self-contained** profile: provider table + catalog + sandbox |
| `codex-marvis.cmd` | one-command launcher: starts the bridge, then runs `codex -p marvis` |
| `marvis-bridge-start.cmd` | starts (or confirms) the bridge and exits |

Both launchers pin `MARVIS_BRIDGE_PORT` to the same value `install.mjs --port` wrote into
`marvis.config.toml`. That is not cosmetic: if the two disagree, Codex dials a dead port and
the only symptom is `Reconnecting... waiting for network`.

`config.toml` itself is **not modified** — verify with
`diff ~/.codex/config.toml ~/.codex/config.toml.bak-*`.

### Why a sibling profile file, not a `[profiles.x]` table

Codex 0.167 rejects profile tables inside `config.toml`:

```
Error loading config.toml: --profile `marvis` cannot be used while C:\…\config.toml contains
legacy `profile = "marvis"` or `[profiles.marvis]` config; move those settings into
C:\…\marvis.config.toml and remove the legacy profile selector/table.
```

That message is the whole design: `<CODEX_HOME>/<name>.config.toml` is read as a sibling file,
and it is **self-contained** — it must carry its own `model_provider`, its own
`[model_providers.marvis]` table and its own `model_catalog_json`. Measured both ways:

| `marvis.config.toml` contains | result |
|---|---|
| provider table + catalog + model | `provider: marvis`, answers |
| only `model = "deepseek-v4-pro-external"` | `provider: openai`, then `ERROR: Reconnecting... 2/5` |

So this install is purely additive: your `config.toml` keeps `gpt-6.1-sol`, your ~40 MCP
servers, your marketplaces and your project trust entries. Plain `codex` behaves exactly as
before; `-p marvis` switches to Marvis.

**Measured, not assumed**: the profile is *merged over* the base config, not substituted for
it. A `-p marvis` session handed the bridge **304 tool definitions, 288 of them MCP**
(`antidebug_breaker, binaryninja, blitzstrike, chrome_devtools, chrome_mcp, ida, ilspy_mcp,
jd_mcp_duo`, plus core `exec_command`/`write_stdin`/`view_image`/`collaboration__*`). So the
Marvis-hosted model gets the same tool surface as a native one — the migration is not a
downgrade. Confirm it yourself with:

```bash
MARVIS_BRIDGE_VERBOSE=1   # then read logs/bridge.err.log for the `[gw] turn { tools: N }` line
```

### The desktop app: a profile cannot reach it

The ChatGPT desktop app (`ChatGPT.exe` / the `OpenAI.Codex` MSIX) never runs
`codex -p marvis`. It spawns `codex.exe app-server` with `CODEX_HOME=~/.codex` and starts every
thread from the **global** `config.toml`. A profile is invisible to it, so before doing anything
else, decide which of these you are installing for:

| target | install |
|---|---|
| CLI only | `node install.mjs` — profile-based, `config.toml` untouched |
| desktop app, or both | the above **plus** `node install-desktop.mjs` |
| desktop app managed by cc-switch | the above **plus** `node register-cc-switch.mjs --activate` |

`model_provider` is a **global** key, and a catalog entry cannot name its own provider (verified:
a catalog model entry has no provider field, and only `thread/start` accepts a per-thread
`modelProvider` override, which the desktop UI never sends). So the only lever is to make the
global provider the bridge — which is why the bridge is a **unified gateway** rather than a
Marvis-only server: models it does not own are passed through to the upstream named in
`upstream.json`, so pointing the global provider here does not take your other models away.

```bash
node install-desktop.mjs --dry-run    # show the new head + what is preserved
node install-desktop.mjs              # backup config.toml, then rewrite it
node install-desktop.mjs --revert     # restore the most recent backup
```

It rewrites only `model_provider` / `model` / `model_reasoning_effort` /
`model_catalog_json` at the top and the `[model_providers.marvis]` table. Every other table is
preserved: measured 135 preserved, 0 dropped, on a config with 33 `[mcp_servers.*]` blocks.

Health tells you which mode the bridge is in — a `null` `upstream` means Marvis-only:

```bash
curl http://127.0.0.1:8865/health
# {"ok":true,"models":7,"port":8865,"upstream":{"baseUrl":"…","source":"upstream.json"}}
```

The passthrough path is covered by its own test, because the real upstream may be down and an
error message would only prove the *routing decision*, not the forwarding:

```bash
node test-passthrough.mjs     # 17 checks, own stub upstream, live bridge on 8865 untouched
node test-desktop.mjs         # 24 checks: the app's own codex.exe app-server, real ~/.codex, real turn
```

The first asserts what an error path cannot: the outgoing request carries the **upstream** token
and never the caller's, the body arrives intact, the upstream's SSE stream reaches the caller
unmodified, upstream 5xx is relayed as 5xx, and a Marvis model still goes to Marvis. The second
drives the desktop binary itself — `model/list`, `thread/start` (provider must come back
`marvis`), and `turn/start` with the answer read off the notification stream. Both passed on
2026-12-07; `node probe-appserver-schema.mjs` enumerates the 192 app-server methods if a future
Codex renames one.

Two app-server facts that make a naive test look broken when it is not: `turn/start` returns
*before* the answer exists (`items:[], status:"inProgress"`), the text arriving as
`item/agentMessage/delta` notifications; and `turn/completed` carries the id at
`params.turn.id`, with no top-level `params.turnId`. `model/list` is a single page
(`nextCursor: null`); 16 visible models is correct, because the catalog's other 3
(`gpt-daybreak-blue-latest`, `gpt-daybreak-red-latest`, `codex-auto-review`) are
`visibility:"hide"`.

### cc-switch: register a provider, do not hand-edit

If cc-switch manages `~/.codex/config.toml`, a hand edit is temporary — every provider switch
overwrites the file with that provider's stored `settings_config.config`. The durable install is
to register the bridge as a provider:

```bash
node register-cc-switch.mjs --dry-run      # show the row and the bridge reachability
node register-cc-switch.mjs                # insert the provider
node register-cc-switch.mjs --activate     # ...and make it current
node register-cc-switch.mjs --remove       # delete it again
```

Two things that are easy to get wrong, both measured:

- **Seed from the live `config.toml`, not from a stored provider.** cc-switch's own current
  provider here held 11171 bytes of TOML with 3 `mcp_servers`, while the live file had 17224
  bytes with 33. Deriving the new provider from the DB row would have registered a provider
  that deletes 30 MCP servers the first time you switch to it. That is why `--base-file`
  (default: the live `~/.codex/config.toml`) is the default and `--base <provider-id>` is the
  opt-in.
- **"Current provider" lives in two places.** `providers.is_current` in `cc-switch.db` **and**
  `settings.json.currentProviderCodex`. Setting only the DB row leaves the UI and the switch
  path believing the old provider is active, so the next switch silently reverts the file.
  `--activate` writes both.

Round-trip verified (`node roundtrip.mjs` equivalent, run 2026-12-07): with the Marvis entry's
stored TOML used verbatim as `config.toml`, `model/list` returns 19 models (7 Marvis + 11
native), `thread/start` reports provider `marvis`, and a real turn through
`codex.exe app-server` returns the expected token with 0 error events — and the same holds after
switching away to another provider and back.

`settings.common_config_codex` is merged over providers, not pasted in, so a key it also defines
does not produce a duplicate-key TOML error: measured, the provider's
`model_reasoning_effort = "xhigh"` won over the common config's `"low"` in the written file.

## Use

```bash
"%CODEX_HOME%\codex-marvis.cmd"                      # interactive, default Marvis model
"%CODEX_HOME%\codex-marvis.cmd" -m hy3               # another Marvis model
"%CODEX_HOME%\codex-marvis.cmd" exec "fix the tests" # any codex argument passes through
```

Or, with the bridge already running:

```bash
codex -p marvis                 # the profile is self-contained; no config.toml edit needed
codex -p marvis -m hy3
codex -p marvis exec "…"
```

Native models are unaffected: plain `codex` still uses whatever your `config.toml` sets.

### Two things that silently break it after a day

Both were hit for real on 2026-12-07, hours apart, and neither announces itself.

**1. Closing the black box kills the bridge.** `ensure-bridge.mjs` starts the gateway through
`Win32_Process.Create`, and the first launcher it handed WMI was a `.cmd`. `cmd.exe` *and*
`node.exe` are console-subsystem binaries (node.exe header: subsystem 3), so `CreateProcess` gave
the bridge a fresh **visible console window**. Closing that window does not "hide" the app — the
console sends `^C` to its children, and the gateway exits. `logs/bridge.out` ends exactly like
this:

```
[marvis-bridge] listening http://127.0.0.1:8865  models=…
recv failed with error: 10054
^C
```

The launcher now writes `start-bridge.vbs` and asks WMI for `wscript.exe` (GUI subsystem, so WMI
creates it with no console at all), with `sh.Run "cmd /c …", 0, False` to hide the redirect shell
too. Nothing clickable remains. If you ever see that `^C` again, the launcher regressed — check
that `ensure-bridge.mjs` still spawns `wscript`, not a `.cmd`, and that
`~/.codex/marvis-bridge/start-bridge.vbs` exists.

**2. The desktop app auto-updates and takes its directory with it.** The version tuple in
`C:\Program Files\WindowsApps\OpenAI.Codex_<version>_x64__<hash>` changes on every update, so any
hardcoded `codex.exe` path stops existing. Measured: `26.1123.13983.0` → `26.1201.5006.0`
overnight, after which `test-desktop.mjs` printed `SKIP: codex.exe not found` — which reads
exactly like a broken install when nothing was wrong. `codex-locate.mjs` now resolves the binary
at runtime, in this order: `CODEX_EXE` → `Get-AppxPackage -Name OpenAI.Codex` `InstallLocation` →
newest `OpenAI.Codex_*` under `WindowsApps` → `codex` on `PATH`.

The appx step is **not** redundant with listing the folder: `C:\Program Files\WindowsApps` is
ACL-locked for ordinary users, so `readdirSync` throws and every appx looks uninstalled. Measured
on this machine — direct listing returned nothing while the app was installed and working. Only
the deployment API reports the truth.

Your `~/.codex/config.toml` is *not* touched by an app update (the provider/catalog keys
survived it), so a desktop upgrade alone never breaks the migration. The launcher and the
locator were the only casualties.

### Resuming: the profile is part of the session

A session created under `-p marvis` records `model_provider: "marvis"`, and Codex refuses to
open it unless that provider is configured in the current invocation:

```
Error: thread/resume: thread/resume failed: This chat uses model provider "marvis", which is
no longer configured. Restore this provider's configuration to continue.
  (code -32600), data: {"type":"modelProviderNotConfigured","modelProvider":"marvis"}
```

`codex-marvis.cmd` always passes `-p marvis`, so resuming a Marvis session through it works —
but mind where `--skip-git-repo-check` goes, because `codex resume` takes it in a different
position than `codex exec`:

```bash
codex-marvis.cmd exec resume <SESSION_ID> --skip-git-repo-check "next prompt"   # works
codex -p marvis exec resume <SESSION_ID> --skip-git-repo-check "next prompt"     # same thing
codex -p marvis resume <SESSION_ID>                                              # interactive
codex-marvis.cmd resume <SESSION_ID> --skip-git-repo-check "next prompt"         # error:
                          # unexpected argument '--skip-git-repo-check' found
```

Going through bare `codex resume` for a Marvis session needs `codex -p marvis resume …`.

## Which slots really read images

The upstream router moved, so the vendored catalogue's `vision` flags were wrong in **both**
directions. Measured 2026-12-07 by sending a PNG containing four random digits and requiring
those exact digits back; the negative control is the same question with no image attached.

| slot | upstream (live) | reads images | evidence |
|---|---|---|---|
| `deepseek-v4-pro-external` | `deepseek-v4-1-flash-261017` | **yes** | returned `4286`, `1376`, `7394` |
| `main-auto` | `deepseek-v4-1-flash-261017` | **yes** | returned `4286` |
| `HY-Vision-2.0-instruct` | itself | **yes** | returned `4286` |
| `hunyuan-turbos-vision` | `HY-Vision-2.0-instruct` | **yes** | returned `4286` |
| `hy3` | `hy4-flash` | no | answered `4333`, and says it cannot see images |
| `hy3-preview-agent` | `deepseek-v4-flash-ga-260731` | no | "Unable to determine from the incomplete image" |
| `venus-vision-llm` | `default` | no | answered `1286` — a pure hallucination |

Two names are misleading and cannot be fixed from this side: **`deepseek-v4-pro-external` is
a client label for a flash model**, and **`venus-vision-llm` is not a vision model**. Use
`deepseek-v4-pro-external` (or `main-auto`) when you need pictures on a strong model.

The correction lives in `marvis.mjs` as a `MEASURED` overlay, not as an edit to `vendor/`,
because vendor is a byte copy of the dsh-connect-marvis plugin and an edit there would be lost
on the next vendoring. Two places consume it — the catalog (`input_modalities`) and
`resolveModel()` (what the gateway actually forwards) — and **both must agree**: with the flag
right but `resolveModel()` still reading the vendored table, the gateway rewrote every image
to the literal text `[image]`, and the model answered blind while reasoning "no explicit image
displayed in prompt? It says [image]". `verify.mjs` asserts the round trip end to end.

```bash
# attach an image; the prompt goes BEFORE -i, because -i takes a variable-length file list
codex-marvis.cmd exec -m deepseek-v4-pro-external "what number is in this image?" -i shot.png
```

## The three catalog knobs that silently disable tools

Cloning a native catalog entry for a third-party model inherits two settings that make Codex
hand the model **zero tools** — and then the model hallucinates tool syntax instead of
calling anything. Both were measured here, not guessed:

| key | wrong value | symptom | right value |
|---|---|---|---|
| `tool_mode` | `"code_mode_only"` | `tools: 0` in the outgoing request; the model prints `<｜｜DSML｜｜ …>` pseudo-calls | `"direct"` |
| `use_responses_lite` | `true` | same `tools: 0`, even with `tool_mode:"direct"` | `false` |

Plus two parser requirements (`gen-catalog.mjs` handles all of them):

- **`model_catalog_json` must be top-level.** Nest it inside `[model_providers.x]` and Codex
  warns `ignoring 1 unrecognized configuration setting` and uses nothing.
- **A present key must have the right type.** `null` is not a valid string/map:
  `web_search_tool_type: null` fails with
  `invalid type: null, expected string or map`. Delete the key instead.
- **`base_instructions` (or `model_messages.instructions_template`) is required**:
  `model \`x\` is missing both \`base_instructions\` and \`model_messages.instructions_template\``.

## Layout

```
ops/marvis-codex-bridge/
  gateway.mjs          Responses endpoint -> Marvis stream, or passthrough upstream
  translate.mjs        input/tools/reasoning-effort translation + SSE event factory
  marvis.mjs           cloud transport (thin adapter over vendor/)
  desktop-config.mjs   the ONE config.toml -> "global provider = bridge" transform
  gen-catalog.mjs      merge Marvis models into a `codex debug models` dump
  install.mjs          copy runtime + catalog + profile + launchers into a Codex home
  install-desktop.mjs  rewrite config.toml so the DESKTOP app uses the bridge (backup/revert)
  register-cc-switch.mjs  store the bridge as a cc-switch provider (survives provider switches)
  ensure-bridge.mjs    start the bridge detached AND windowless (wscript; a .cmd gets a console
                       whose close sends ^C to the gateway and kills it)
  codex-locate.mjs     resolve the desktop codex.exe at runtime — the versioned WindowsApps path
                       changes on every app update, and the folder is ACL-locked for readdir
  run-codex.mjs        resolve codex.exe (it is often not on PATH) and run it with -p marvis
  verify.mjs           end-to-end self-check: catalog -> health -> text -> tool loop
  test-passthrough.mjs prove passthrough forwarding against a stub upstream (17 checks)
  test-desktop.mjs     prove the desktop app-server serves Marvis (24 checks, real codex.exe)
  probe-appserver-schema.mjs  enumerate app-server's 192 JSON-RPC methods
  upstream.json        passthrough target + token (gitignored; absent = Marvis-only)
  vendor/              byte copies of dsh-connect-marvis lib/{errors,cloud-credentials,
                       cloud-beacon,cloud-client,cloud-models}.js  (node builtins only)
  original-catalog.json  `codex debug models` snapshot, so catalog regeneration is offline
```

## Uninstall

```bash
node install.mjs --uninstall --dry-run            # see exactly what would go
node install.mjs --uninstall                      # remove this install
node install.mjs --uninstall --restore-catalog    # also put the pre-install catalog back
```

It removes only the files it created: `marvis-bridge/`, `marvis.config.toml`, both `.cmd`
launchers, the merged `model-catalog.json`, and — only if it points at *this* install — the
Startup `.vbs`. Your `config.toml` was never modified, so nothing there needs undoing. The
pre-install catalog backup (`model-catalog.json.precatalog-marvis.bak`) is kept unless you pass
`--restore-catalog`, because a catalog you curated after installing would otherwise be
silently reverted.

That backup is only written when the existing catalog is genuinely pre-install (no Marvis
slugs in it). A catalog this installer already generated is not copied to `.bak` — doing so
would produce a "restore" that restores nothing, which is exactly what a first naive version
did (the `.bak` came out byte-identical to the merged file).

The bridge process is not killed for you (it is detached from the installer):

```bash
pwsh -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='node.exe'\" |
  Where-Object { \$_.CommandLine -like '*gateway.mjs*' } | ForEach-Object { Stop-Process -Id \$_.ProcessId -Force }"
```

## Notes and limits

- **A dead bridge looks like a network outage, not a config error.** With nothing listening on
  8865, `codex -p marvis …` prints `ERROR: Reconnecting... waiting for network` and retries
  forever instead of failing fast (measured). That is why `codex-marvis.cmd` runs
  `ensure-bridge.mjs` *before* exec'ing Codex, and why `--autostart` exists. If you invoke
  `codex -p marvis` directly, start the bridge first:

  ```bash
  node "%CODEX_HOME%\marvis-bridge\ensure-bridge.mjs"     # or marvis-bridge-start.cmd
  curl -s http://127.0.0.1:8865/health                     # {"ok":true,"models":7,"port":8865}
  ```
- **`main-auto` has a flaky upstream, not a flaky bridge.** It reports upstream
  `deepseek-v4-1-flash-261017` (the same as `deepseek-v4-pro-external`), yet against a ~446 KB
  request (454 tool definitions, 3 messages) it once failed with `ERROR: stream disconnected
  before completion: [CONTEXT_WINDOW_EXCEEDED] 3000100: max input token error` and then passed
  3/3 on retry — the same request that the other six models accepted. If you see that error on
  `main-auto`, retry; it is not a context overflow you can fix by shortening the prompt.
  `deepseek-v4-pro-external` is the stable default for tool-heavy work.
- **Reasoning effort**: Codex's ladder is wider than Marvis's. `low|medium|high` pass
  through; `xhigh|max|ultra|minimal` collapse to `high`; an absent effort omits the field
  (rather than guessing). Verified with `-c model_reasoning_effort="ultra"`.
- **Reasoning output**: Marvis streams `reasoning_content`, re-emitted as
  `response.reasoning_summary_text.delta`. `hy3` emits none at all, so its catalog entry
  advertises only a two-step ladder.
- **Vision**: four slots get `input_modalities: ["text","image"]` — `deepseek-v4-pro-external`,
  `main-auto`, `HY-Vision-2.0-instruct`, `hunyuan-turbos-vision`. The rest degrade an image
  part to an `[image]` marker instead of shipping base64 as text (that would be ~388k tokens).
  See "Which slots really read images" above for the measurements.
- **Namespaced tools** (`multi_agent_v1`, `clock`, `collaboration`) have no chat form, so
  `translate.mjs` flattens `ns__inner` outbound and un-flattens the model's call back to the
  inner name inbound — Codex keys a tool by its original name.
- **Truncation**: `finish_reason: "length"` is reported as `status: "incomplete"` with
  `incomplete_details.reason = "max_output_tokens"`, so Codex does not treat a cut-off answer
  as finished work.
- **`codex` is often not on PATH.** The desktop app ships it as
  `%LOCALAPPDATA%\OpenAI\Codex\bin\<build-hash>\codex.exe` and never links it;
  `run-codex.mjs` resolves `CODEX_BIN` → `where codex` → newest build-hash directory.
- **Token freshness**: `marvis.mjs` re-reads the login cookie at most once a minute, so a
  refreshed Marvis token is picked up without restarting the bridge.
- The bridge listens on loopback only. It performs no auth of its own (the profile sends a
  placeholder bearer token) — do not expose port 8865 beyond `127.0.0.1`.
