<#
mcp-version-audit.ps1 — 官方 registry + GitHub release + 本地安装版本 三方对账

用途：overall-mcp 的「检查 MCP 更新」只认 npx/uvx 固定版本形态（lib/updates.js:39-100），
      自研 / 直接二进制 / streamable-http 一律 detectable:false。本脚本补上这一段。

三层数据来源（互不重叠，逐层降级）：
  1. npm registry / PyPI        — 包运行器形态的官方版本
  2. GitHub releases API        — 有 release 的二进制/自研上游
  3. 本地安装实况                — uv tool list / uv tool list --outdated

输出：
  - 控制台表格
  - $DSH_HOME/overall-mcp/version-audit.json  （结构化，供定时任务 diff）

用法：
  pwsh -NoProfile -File ops\mcp-version-audit.ps1
  pwsh -NoProfile -File ops\mcp-version-audit.ps1 -Json
  pwsh -NoProfile -File ops\mcp-version-audit.ps1 -SkipGithub   # 省 GitHub 配额

GitHub 匿名限额 60 次/小时/IP，未认证时串行请求，失败进 failed 而非当成最新。
本脚本只读，不执行任何升级；channel 列给出该条目的升级命令。
#>
[CmdletBinding()]
param(
  [switch]$Json,
  [switch]$SkipGithub,
  [string]$RegistryFile = (Join-Path $env:DSH_HOME 'overall-mcp\registry.json'),
  [string]$OutputFile   = (Join-Path $env:DSH_HOME 'overall-mcp\version-audit.json')
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
$UA = @{ 'User-Agent' = 'dsh-mcp-version-audit'; 'Accept' = 'application/json' }

function New-Row {
  param([string]$Name, [string]$Kind, [string]$Package, $Local, $Latest, [string]$Channel, [string]$Note)
  # stamp:xxx 只是文件落盘日期，不是版本号，绝不能拿去和 latest 比（否则全是假 OUTDATED）
  $state = if ("$Local" -like 'stamp:*') { 'stamp-only' }
           elseif (-not $Local -or -not $Latest) { 'unknown' }
           elseif ($Local -eq $Latest)           { 'up-to-date' }
           else                                  { 'OUTDATED' }
  [pscustomobject]@{
    name    = $Name
    kind    = $Kind        # pkg-runner | uv-tool | binary | script | http
    package = $Package
    local   = if ($Local -like 'stamp:*') { "$Local" } elseif ($Local) { "v$Local" } else { $null }
    latest  = if ($Latest) { "v$Latest" } else { $null }
    state   = $state
    channel = $Channel
    note    = $Note
  }
}

# ── 0. registry.json + 上游坐标 sidecar ─────────────────────────────────────
# registry.json 由插件在每次变更时整份重写（index.js:9122 save()），运行期手改会被
# 覆盖；所以上游坐标放独立 sidecar，只在内存里与 registry 行合并。
$servers = @()
if (Test-Path $RegistryFile) {
  $reg = Get-Content $RegistryFile -Raw | ConvertFrom-Json
  $servers = @($reg.servers)
}

$sidecar = Join-Path (Split-Path -Path $RegistryFile -Parent) 'upstreams.json'
if (Test-Path -LiteralPath $sidecar) {
  $map = (Get-Content -LiteralPath $sidecar -Raw | ConvertFrom-Json).servers
  foreach ($s in $servers) {
    $m = $map.($s.name)
    if (-not $m) { continue }
    foreach ($k in 'upstream','repository','localVersion') {
      if ($m.$k -and -not $s.$k) {
        $s | Add-Member -NotePropertyName $k -NotePropertyValue $m.$k -Force
      }
    }
  }
}

# ── 1. uv tool 本地实况 ─────────────────────────────────────────────────────
$uvLocal    = @{}
$uvOutdated = @{}
if (Get-Command uv -ErrorAction SilentlyContinue) {
  foreach ($l in (& uv tool list 2>$null | Where-Object { $_ -notmatch '^DEBUG' })) {
    if ($l -match '^(\S+)\s+v?([0-9][^\s]*)') { $uvLocal[$Matches[1]] = $Matches[2] }
  }
  foreach ($l in (& uv tool list --outdated 2>$null | Where-Object { $_ -notmatch '^DEBUG' })) {
    if ($l -match '^(\S+)\s+v?([0-9][^\s]*)\s+\[latest:\s*([^\]]+)\]') {
      $uvOutdated[$Matches[1]] = @{ local = $Matches[2]; latest = $Matches[3] }
    }
  }
}

$rows = New-Object System.Collections.ArrayList
$seen = @{}

# ── 2. registry 条目分类 ────────────────────────────────────────────────────
foreach ($s in $servers) {
  if (-not $s.name) { continue }
  $seen[$s.name] = $true
  $cmd  = [string]$s.command
  $sargs = @($s.args)
  $head = if ($cmd) { ($cmd -split '[\\/]')[-1].ToLowerInvariant() } else { '' }

  # 2a. 包运行器形态 → 已在面板更新链内，这里只做旁证
  if ($head -in @('npx','npx.cmd','npm','npm.cmd','pnpm','yarn','bunx','uvx','uvx.exe','uv','pipx')) {
    $pkgToken = $sargs | Where-Object { $_ -notmatch '^-' } | Select-Object -Last 1
    $pkg = $null; $ver = $null
    if ($pkgToken) {
      $at = if ("$pkgToken".StartsWith('@')) { "$pkgToken".IndexOf('@',1) } else { "$pkgToken".IndexOf('@') }
      if ($at -gt 0) { $pkg = "$pkgToken".Substring(0,$at); $ver = "$pkgToken".Substring($at+1) }
      else { $pkg = "$pkgToken" }
    }
    $latest = $null
    if ($pkg) {
      try {
        if ($head -like 'uv*' -or $head -eq 'pipx') {
          $latest = (Invoke-RestMethod "https://pypi.org/pypi/$pkg/json" -Headers $UA -TimeoutSec 12).info.version
        } else {
          $latest = (Invoke-RestMethod "https://registry.npmjs.org/$($pkg -replace '/','%2f')/latest" -Headers $UA -TimeoutSec 12).version
        }
      } catch { }
    }
    [void]$rows.Add((New-Row $s.name 'pkg-runner' $pkg $ver $latest 'overall_mcp_update' '已在面板更新链内'))
    continue
  }

  # 2b. uv tool 安装的二进制（wireshark-mcp / pyghidra-mcp / semble …）
  $exe = ($cmd -split '[\\/]')[-1] -replace '\.exe$',''
  if ($exe -and $uvLocal.ContainsKey($exe)) {
    $local  = $uvLocal[$exe]
    $latest = $uvOutdated[$exe].latest
    [void]$rows.Add((New-Row $s.name 'uv-tool' $exe $local $latest "uv tool upgrade $exe" 'uv tool list --outdated'))
    continue
  }

  # 2c. streamable-http → 版本只能问服务端自身
  if ($s.transport -eq 'streamable-http' -or $s.url) {
    [void]$rows.Add((New-Row $s.name 'http' $s.url $null $null 'deploy' '更新=重新部署服务端'))
    continue
  }

  # 2d. 直接二进制 / 脚本 → 有 GitHub 上游就比版本
  $repoHint = $null
  if ($s.upstream)   { $repoHint = [string]$s.upstream }
  if (-not $repoHint -and $s.repository) { $repoHint = [string]$s.repository }

  # 本地版本来源，按可信度递减：sidecar 手填 > exe 的 PE FileVersion > 只有文件日期
  $localVer = $null
  $localSrc = $null
  if ($s.localVersion) { $localVer = [string]$s.localVersion; $localSrc = 'sidecar' }
  elseif ($cmd -and (Test-Path -LiteralPath $cmd)) {
    try {
      $vi = (Get-Item -LiteralPath $cmd).VersionInfo
      if ($vi.FileVersion -and $vi.FileVersion.Trim()) {
        $localVer = ($vi.FileVersion.Trim() -replace '^\D*(\d)', '$1'); $localSrc = 'PE FileVersion'
      } elseif ($vi.ProductVersion -and $vi.ProductVersion.Trim()) {
        $localVer = ($vi.ProductVersion.Trim() -replace '^\D*(\d)', '$1'); $localSrc = 'PE ProductVersion'
      }
    } catch { }
  }

  $latestVer = $null
  $note = '无上游坐标，无法比对'
  if ($repoHint -and -not $SkipGithub) {
    $slug = @((($repoHint -replace '^https?://(www\.)?github\.com/','' -replace '\.git$','' -replace '/+$','') -split '/') | Select-Object -First 2)
    if ($slug.Count -ge 2) {
      $full = "$($slug[0])/$($slug[1])"
      try {
        $rel = Invoke-RestMethod "https://api.github.com/repos/$full/releases/latest" -Headers $UA -TimeoutSec 15
        $latestVer = ($rel.tag_name -replace '^v','')
        $note = "GitHub $full releases/latest"
      } catch {
        $code = $_.Exception.Response.StatusCode.value__
        if ($code -eq 404) {
          # 无 release 不代表无版本：回落到 tags（releases/latest 对只有 tag 的仓库返回 404）
          try {
            $tags = @(Invoke-RestMethod "https://api.github.com/repos/$full/tags?per_page=10" -Headers $UA -TimeoutSec 15)
            if ($tags.Count -gt 0) {
              $latestVer = ($tags[0].name -replace '^v','')
              $note = "GitHub $full tags（无 release，取最新 tag）"
            } else { $note = "GitHub $full 无 release 也无 tag" }
          } catch { $note = "GitHub $full 不可达（HTTP $($_.Exception.Response.StatusCode.value__)）" }
        } else {
          $note = "GitHub $full 不可用（HTTP $code）"
        }
      }
    }
  } elseif ($repoHint) {
    $note = 'github 查询已跳过（-SkipGithub）'
  }

  $kind = if ($exe -match '^python|^java' -or $cmd -match '\.(py|bat)$') { 'script' } else { 'binary' }
  # 版本号探测不到时用文件落盘时间当"多久没动过"的线索，但绝不拿它和 latest 比
  if (-not $localVer -and $cmd -and (Test-Path -LiteralPath $cmd)) {
    try { $localVer = 'stamp:' + (Get-Item -LiteralPath $cmd).LastWriteTimeUtc.ToString('yyyyMMdd'); $localSrc = '文件日期' } catch { }
  }
  if ($localSrc) { $note = "$localSrc；$note" }
  [void]$rows.Add((New-Row $s.name $kind $exe $localVer $latestVer 'manual' $note))
}

# ── 3. uv 装了但没进 registry 的工具（反向发现）──────────────────────────────
foreach ($t in $uvLocal.Keys) {
  if (-not $seen.ContainsKey($t) -and $uvOutdated.ContainsKey($t)) {
    [void]$rows.Add((New-Row $t 'uv-tool' $t $uvOutdated[$t].local $uvOutdated[$t].latest "uv tool upgrade $t" '未注册为 MCP，但可升级'))
  }
}

$result = [pscustomobject]@{
  at         = (Get-Date).ToString('o')
  registry   = $RegistryFile
  total      = $rows.Count
  outdated   = @($rows | Where-Object { $_.state -eq 'OUTDATED' }).Count
  unknown    = @($rows | Where-Object { $_.state -eq 'unknown' }).Count
  stampOnly  = @($rows | Where-Object { $_.state -eq 'stamp-only' }).Count
  # firstSeen：让定时任务能区分「一直旧」和「刚变旧」（新出现的 OUTDATED 才需要打扰用户）
  firstSeen  = @{}
  rows       = @($rows)
}
$prevFile = $OutputFile
if (Test-Path -LiteralPath $prevFile) {
  try {
    $prev = Get-Content -LiteralPath $prevFile -Raw | ConvertFrom-Json
    foreach ($p in @($prev.rows)) {
      if ($p.name -and $p.state -eq 'OUTDATED') {
        $result.firstSeen[$p.name] = if ($p.firstSeen) { $p.firstSeen } else { $prev.at }
      }
    }
  } catch { }
}
foreach ($r in $rows) {
  if ($r.state -eq 'OUTDATED' -and -not $result.firstSeen.ContainsKey($r.name)) {
    $r | Add-Member -NotePropertyName firstSeen -NotePropertyValue $result.at -Force
  } elseif ($r.state -eq 'OUTDATED') {
    $r | Add-Member -NotePropertyName firstSeen -NotePropertyValue $result.firstSeen[$r.name] -Force
  }
}

# ── 4. 输出 ─────────────────────────────────────────────────────────────────
if ($Json) {
  $result | ConvertTo-Json -Depth 5
} else {
  $rows | Sort-Object @{e={[int]($_.state -eq 'OUTDATED')};Descending=$true}, name |
    Format-Table name,kind,package,local,latest,state,channel -AutoSize |
    Out-String -Width 200 | Write-Host

  Write-Host ("共 {0} 条：OUTDATED {1}，stamp-only {2}，unknown {3}" -f `
    $result.total, $result.outdated, $result.stampOnly, $result.unknown)
  $od = @($rows | Where-Object { $_.state -eq 'OUTDATED' })
  if ($od) {
    Write-Host "`n可执行（本脚本只打印，不执行）：" -ForegroundColor Yellow
    foreach ($r in $od) {
      $new = if ($r.firstSeen -eq $result.at) { ' [新]' } else { '' }
      Write-Host ("  {0,-18} {1}{2}" -f $r.name, $r.channel, $new)
    }
  }
  $so = @($rows | Where-Object { $_.state -eq 'stamp-only' })
  if ($so) {
    Write-Host "`n版本号探测不到、只有文件日期（需要在 upstreams.json 补 localVersion 才能比对）：" -ForegroundColor DarkYellow
    foreach ($r in $so) { Write-Host ("  {0,-18} {1}  {2}" -f $r.name, $r.local, $r.note) }
  }
}

try {
  $dir = Split-Path -Path $OutputFile -Parent
  if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
  $result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutputFile -Encoding UTF8
  if (-not $Json) { Write-Host "`n-> $OutputFile" -ForegroundColor DarkGray }
} catch { Write-Warning "写 version-audit.json 失败：$($_.Exception.Message)" }

if ($result.outdated -gt 0) { exit 1 } else { exit 0 }
