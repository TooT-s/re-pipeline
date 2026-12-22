# Pre-upgrade backup + post-upgrade remediation

## Snapshot (run BEFORE updating the app)

```powershell
$pd = 'C:\Users\20484\.dsh\profiles\desktop'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$dst = "C:\Users\20484\Documents\Default Project\tmp\dsh-upgrade-snap-$stamp"
New-Item -ItemType Directory -Path $dst -Force | Out-Null

Copy-Item "$pd\package.json"      "$dst\package.json"      -Force
Copy-Item "$pd\cordis.patch.yml"  "$dst\cordis.patch.yml"  -Force
Copy-Item "$pd\pnpm-lock.yaml"    "$dst\pnpm-lock.yaml"    -Force
Copy-Item "$pd\pnpm-workspace.yaml" "$dst\pnpm-workspace.yaml" -Force
Copy-Item "$pd\cordis.yml"        "$dst\cordis.yml"        -Force

# record exactly what was installed, for post-mortem diffing
& 'C:\Program Files\nodejs\npm.cmd' --prefix $pd ls --depth=0 --json 2>$null | Out-File "$dst\installed.json" -Encoding utf8
"snapshot -> $dst"
```

## Why two of the three regressions need no action

`app-boot` resolves bundles **installation-first** (`lib/index.js:3010-3022`):

> The installation-first order is the contract that `@deepseek-ai/dsh-base`
> (and every other in-box bundle) always comes from the same installation
> as the running dsh, never from a profile-local copy.

`dsh-tool-subagent` is shipped inside `app.asar` at
`dsh/node_modules/@deepseek-ai/dsh-tool-subagent/package.json`, so after the
app updates to 0.3.0-rc.4 the resolver picks the **app** copy and the profile
copy is never consulted. It only looked broken because the compatibility scan
read the profile copy. `dsh-sdk-protocol` is a transitive dep of
`dsh-subagent-codex`, not enabled on its own.

## Actual remediation (run AFTER the app reaches 0.3.0-rc.4)

Order is not arbitrary — installing either package before the host update makes
it *disappear* instead of upgrading, because each declares a 0.3.x floor that
the current 0.2.2-rc.5 host does not satisfy.

```powershell
$pd = 'C:\Users\20484\.dsh\profiles\desktop'
$dsh = 'C:\Users\20484\AppData\Local\Programs\DeepSeek Harness\resources\runtime\cli\bin\dsh.cmd'

# 1. confirm the app actually reports 0.3.0-rc.4 before touching anything
$rj = Get-Content 'C:\Users\20484\AppData\Local\Programs\DeepSeek Harness\resources\runtime\primary-runtime\runtime.json' -Raw | ConvertFrom-Json
"host = $($rj.desktopVersion)  (must be 0.3.0-rc.4 or newer)"
if ($rj.desktopVersion -notmatch '^0\.3\.') { throw 'host is not on 0.3.x yet — stop' }

# 2. dsh-subagent-codex -> 0.3.0-rc.4  (app never ships it; 0 asar entries)
#    注意子命令是 `add`，不是 `install`：`dsh plugin` 把参数原样转发给 pnpm，
#    而 pnpm 的 `install` 不接受位置包规格（`ERR_PNPM_SPEC_NOT_SUPPORTED_BY_CLI_COMMAND`）。
& $dsh plugin --profile desktop add '@deepseek-ai/dsh-subagent-codex@0.3.0-rc.4'

# 3. dsh-connect-doubao -> 0.8.7  (engines.dsh >=0.3.0-rc.1; patch yml byte-identical to 0.8.5)
& $dsh plugin --profile desktop add 'dsh-connect-doubao@0.8.7'
```

## Verification (the part that must not be skipped)

```powershell
cd 'C:\Users\20484\Documents\Default Project'
& 'C:\Program Files\nodejs\node.exe' tmp/compat-verdict-final.mjs
```

Expected after a clean upgrade: **`REGRESSIONS: none`**.

Then confirm the two plugins are actually alive in the running host, not merely
installed — a package can be present and still be absent from the fiber tree:

```
plugin_manager(action="list_plugins")   # look for:
  include:dsh-connect-doubao   enabled=true  fiberPhase=active
  include:dsh-subagent-codex   enabled=true  fiberPhase=active
```

`fiberPhase=failed` does **not** self-heal through HMR — toggle it off and on
via `plugin_manager set_plugin` to force a remount (this is exactly how
`dsh-cot-translation-fix` was recovered).

## If the app update goes wrong

Restore the four files from the snapshot directory, then let the app rewrite
them on next boot:

```powershell
$snap = '<the tmp\dsh-upgrade-snap-... directory printed above>'
$pd   = 'C:\Users\20484\.dsh\profiles\desktop'
foreach ($f in 'package.json','cordis.patch.yml','pnpm-lock.yaml','pnpm-workspace.yaml','cordis.yml') {
  Copy-Item "$snap\$f" "$pd\$f" -Force
}
```

Boot never hard-fails on an incompatible plugin: `loadProfileDirectory` catches
the throw into `skippedBundles` (`lib/index.js:3064-3069`) and `preflight` sets
`row.disabled = true` with a stderr warning (`lib/index.js:3572-3576`). A bad
upgrade loses functionality; it does not brick the environment.
