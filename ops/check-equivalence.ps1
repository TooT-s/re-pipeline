# 跨入口等价性检查:CLI(triage)与 MCP(re_triage)对同一目标必须给出同一份事实。
#
# 为什么需要它:
#   2026-11-03 实测过两次"静默失真" —— 编码切换打掉摘要解析、旧进程跑旧代码。
#   每次都是"看起来 ok,数字没了"。这条检查把"两个入口一致"变成机器可验的断言,
#   而不是"我手动比过一次"。
#
# 用法:
#   .\check-equivalence.ps1 -Target <exe>
#   .\check-equivalence.ps1 -Target <exe> -Json
#
# 输出(单行):sha=SAME|steps=SAME|mit=6|con=1
#   sha   : 两份证据的 subject.sha256 是否一致
#   steps : 各 step 的 stdout_sha256 集合是否一致(证明两边真各自跑了工具)
#   mit/con: MCP 侧解析出的 mitigations 条数 / conflicts 条数
#
# 退出码:0 全部一致 / 1 有不一致

[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Target,
  [switch]$Json
)

$ErrorActionPreference = 'Stop'
$ops = $PSScriptRoot
$py = 'D:\python.exe'
if (-not (Test-Path $py)) { $py = 'python' }

if (-not (Test-Path -LiteralPath $Target)) { throw "目标不存在: $Target" }

# ── CLI 侧 ─────────────────────────────────────────────────────────────────
& pwsh -NoProfile -File (Join-Path $ops 'revidence.ps1') triage $Target *>&1 | Out-Null
$cliFile = Get-ChildItem (Join-Path $ops 'evidence') -Filter 'triage-*.json' |
  Sort-Object LastWriteTime | Select-Object -Last 1
$cli = Get-Content $cliFile.FullName -Raw | ConvertFrom-Json

# ── MCP 侧 ─────────────────────────────────────────────────────────────────
$argFile = Join-Path $env:TEMP ("eq-args-" + [guid]::NewGuid().ToString('n') + ".json")
@{ path = (Resolve-Path -LiteralPath $Target).Path } |
  ConvertTo-Json -Compress | Set-Content $argFile -Encoding UTF8
try {
  $raw = & $py (Join-Path $ops 'mcp-call.py') $py (Join-Path $ops 're-mcp.py') -- re_triage "@$argFile" 2>$null | Out-String
  $mcp = $raw | ConvertFrom-Json
}
finally {
  Remove-Item $argFile -Force -ErrorAction SilentlyContinue
}
if (-not $mcp -or -not $mcp.ok) {
  $msg = if ($mcp) { "MCP 调用失败: $($mcp.error)" } else { 'MCP 调用无输出' }
  if ($Json) { [pscustomobject]@{ ok = $false; error = $msg } | ConvertTo-Json -Compress } else { Write-Error $msg }
  exit 1
}

# ── 比对 ───────────────────────────────────────────────────────────────────
$shaCli = $cli.subject.sha256
$shaMcp = $mcp.data.subject.sha256
$stepCli = (($cli.steps | ForEach-Object { $_.stdout_sha256 } | Sort-Object) -join ',')
$stepMcp = (($mcp.data.steps | ForEach-Object { $_.stdout_sha256 } | Sort-Object) -join ',')
$mit = @($mcp.data.mitigations.PSObject.Properties).Count
$con = @($mcp.data.conflicts).Count

$result = [ordered]@{
  ok        = ($shaCli -eq $shaMcp) -and ($stepCli -eq $stepMcp)
  sha       = if ($shaCli -eq $shaMcp) { 'SAME' } else { 'DIFF' }
  steps     = if ($stepCli -eq $stepMcp) { 'SAME' } else { 'DIFF' }
  mit       = $mit
  con       = $con
  cli_file  = $cliFile.Name
  mcp_ev_id = $mcp.evidence_id
}
$result.detail = if ($result.sha -eq 'SAME' -and $result.steps -eq 'SAME') { "sha=SAME|steps=SAME|mit=$mit|con=$con" }
                 else { "sha=$($result.sha)|steps=$($result.steps)|mit=$mit|con=$con" }

if ($Json) {
  $result | ConvertTo-Json -Compress
}
else {
  $result.detail
}
exit $(if ($result.ok) { 0 } else { 1 })
