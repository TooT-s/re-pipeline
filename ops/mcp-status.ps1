# Status of the reversing stack: MCP ports, owning pids, tool counts, live IDA sessions.
#
# 2026-12-03: 端口表按实测重排。原来只认 JEB 8425 与 IDA 8737，把 headless JEB(9425)、
# jadx(18650 插件 / 18651 桥)、Binary Ninja(24642 MCP / 24643 插件桥)、Burp(9876 SSE)
# 全报成 DOWN —— 那些后端其实在跑。JEB 现在两种托管都列，GUI 那行标出来。
param(
  [int]$JebPort = 0,          # 0 = 自动：JEB_MCP_PORT 环境变量，否则 18425
  [int]$IdaPort = 8737,
  [int]$JadxPort = 18650,
  [int]$JadxMcpPort = 18651,
  [int]$BnMcpPort = 24642,
  [int]$BnBridgePort = 24643,
  [int]$BurpPort = 9876,
  [switch]$NoStdio
)

$root = Split-Path $PSScriptRoot -Parent
$probe = Join-Path $root 'jeb-tools\mcp.ps1'
$nexusDir = Join-Path $env:APPDATA 'Hex-Rays\IDA Pro\nexus\instances'
# 2026-12-12: 8425/9425 在本机是 Windows 保留段（bind 必失败），JEB 现在默认 18425，
# 并把真实端口写进 jeb-tools\jeb-mcp-port.txt。优先读那个文件，读不到才用默认值。
if (-not $JebPort -gt 0) { $JebPort = if ($env:JEB_MCP_PORT) { [int]$env:JEB_MCP_PORT } else { 18425 } }
$jebPortFile = Join-Path $root 'jeb-tools\jeb-mcp-port.txt'
if ($JebPort -le 8192 -and (Test-Path $jebPortFile)) {
  $m = [regex]::Match((Get-Content $jebPortFile -Raw), ':(\d{4,5})')
  if ($m.Success) { $JebPort = [int]$m.Groups[1].Value }
}

function Get-PortPid([int]$p) {
  $c = Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($c) { return $c.OwningProcess } else { return $null }
}

function Get-ToolCount([int]$p) {
  if (-not (Get-PortPid $p)) { return $null }
  try {
    $out = & pwsh -NoProfile -File $probe -Port $p -List 2>$null
    return ($out | Where-Object { $_ -notmatch '^server:' }).Count
  }
  catch { return $null }
}

Write-Host '--- MCP endpoints ---'
# JEB：2026-12-12 起只有 headless 一条路径（8425/9425 是 Windows 保留段，bind 必失败）。
# 端口来自 -JebPort / JEB_MCP_PORT / jeb-mcp-port.txt / 18425 回退，见文件头。
foreach ($p in @($JebPort)) {
  $procId = Get-PortPid $p
  if ($procId) {
    $n = Get-ToolCount $p
    Write-Host ("  {0,-4} 127.0.0.1:{1,-5} pid={2,-7} tools={3} ({4})" -f 'JEB', $p, $procId, $n, 'headless')
  }
  else {
    Write-Host ("  {0,-4} 127.0.0.1:{1,-5} DOWN ({2})" -f 'JEB', $p, 'headless')
  }
}
foreach ($item in @(
    @{ n = 'jadx'; p = $JadxPort; extra = 'http, plugin' },
    @{ n = 'jadxmcp'; p = $JadxMcpPort; extra = 'mcp bridge' },
    @{ n = 'BN'; p = $BnMcpPort; extra = 'native MCP' },
    @{ n = 'BNbr'; p = $BnBridgePort; extra = 'plugin bridge' },
    @{ n = 'Burp'; p = $BurpPort; extra = 'SSE' },
    @{ n = 'IDA'; p = $IdaPort; extra = 'ida-mcp' })) {
  $procId = Get-PortPid $item.p
  if ($procId) {
    Write-Host ("  {0,-7} 127.0.0.1:{1,-5} pid={2,-7} {3}" -f $item.n, $item.p, $procId, $item.extra)
  }
  else {
    Write-Host ("  {0,-7} 127.0.0.1:{1,-5} DOWN ({2})" -f $item.n, $item.p, $item.extra)
  }
}

Write-Host '--- MCP stdio endpoints (spawn + initialize + tools/list) ---'
# These have no port: DSH / CC spawn the exe per session. Probing costs one spawn
# (~0.3-1.5 s each), so pass -NoStdio to skip them.
$probeStdio = Join-Path $PSScriptRoot 'mcp-probe-stdio.py'
$pyExe = 'C:\Users\20484\AppData\Local\Programs\Python\Python310\python.exe'
if (-not (Test-Path $pyExe)) { $pyExe = 'D:\python.exe' }
$stdioServers = @(
  @{ n = 'radare2'; exe = 'C:\Users\20484\tools\r2mcp\r2mcp.exe' },
  @{ n = 'reaudit'; exe = 'C:\Users\20484\tools\re-venv\Scripts\re-audit-mcp.exe' }
)
foreach ($s in $stdioServers) {
  if ($NoStdio) { Write-Host ("  {0,-8} skipped (-NoStdio)" -f $s.n); continue }
  if (-not (Test-Path $s.exe)) { Write-Host ("  {0,-8} MISSING {1}" -f $s.n, $s.exe); continue }
  if (-not (Test-Path $probeStdio)) { Write-Host ("  {0,-8} no probe script" -f $s.n); continue }
  try {
    $raw = & $pyExe $probeStdio $s.exe 2>$null | Out-String
    $j = $raw | ConvertFrom-Json
    if ($j.ok) {
      Write-Host ("  {0,-8} {1} v{2}  tools={3}" -f $s.n, $j.serverInfo.name, $j.serverInfo.version, $j.toolCount)
    }
    else { Write-Host ("  {0,-8} FAILED: {1}" -f $s.n, $j.err) }
  }
  catch { Write-Host ("  {0,-8} probe error" -f $s.n) }
}

Write-Host '--- IDA processes / sessions ---'
# NOTE: do not touch Process.MainWindowTitle here - a modal dialog (e.g. the
# "database was not closed properly" warning after a hard kill) makes that
# property call block forever. Win32_Process answers from WMI and never hangs.
$idas = @(Get-CimInstance Win32_Process -Filter "Name='ida.exe' OR Name='idat.exe'" -ErrorAction SilentlyContinue)
if ($idas.Count -gt 0) {
  foreach ($p in $idas) { Write-Host ("  pid={0}  {1}  (started {2})" -f $p.ProcessId, $p.Name, $p.CreationDate) }
}
else { Write-Host '  no IDA GUI running' }

if (Test-Path $nexusDir) {
  Get-ChildItem $nexusDir -Filter *.json -ErrorAction SilentlyContinue | ForEach-Object {
    $j = $null
    try { $j = Get-Content $_.FullName -Raw | ConvertFrom-Json } catch { }
    if ($j) {
      $alive = [bool](Get-Process -Id $j.pid -ErrorAction SilentlyContinue)
      Write-Host ("  session pid={0} proto=v{1} backend={2} alive={3} idb={4}" -f $j.pid, $j.version, $j.backend, $alive, (Split-Path $j.idb_path -Leaf))
    }
  }
}
