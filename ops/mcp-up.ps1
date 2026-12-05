# One-shot bring-up for the whole reversing stack.
#
# 2026-12-03 重写：原来只拉 JEB(8425 GUI) + IDA(8737) + IDA GUI，把这台机器上
# 实际在用的另外四个后端全漏了。现在按"谁真在听"探测并拉起：
#   * JEB    9425 headless(27 工具) / 8425 GUI(33 工具含 open_project)
#   * jadx   jadx-gui 内 jadx-ai-mcp 插件 18650 + jadx-mcp-server 桥 18651(=MCP)
#   * BN     Binary Ninja 原生 MCP 24642 + bn_mcp_bridge 插件 24643
#   * Burp   MCP 扩展 9876(SSE)，stdio 侧由 mcp-proxy-all.jar 桥
#   * IDA    官方 ida-mcp 8737 + GUI 注册 nexus
#
# usage:
#   .\mcp-up.ps1                  # everything
#   .\mcp-up.ps1 -NoIdaGui        # servers only, no GUI window
#   .\mcp-up.ps1 -HeadlessJeb     # JEB 不抢前台按键，直接起 headless
#   .\mcp-up.ps1 -IdaDb "C:\path\x.i64"
param(
  [int]$JebPort = 0,          # 0 = 自动：8425 已在听就用它，否则起 headless 9425
  [switch]$HeadlessJeb,
  [int]$IdaPort = 8737,
  [string]$IdaDb = "$PSScriptRoot\..\ida-tests\hv.exe.i64",
  [switch]$NoIdaGui,
  [switch]$NoJadx,
  [switch]$NoBn,
  [switch]$NoBurp
)

$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
$jebTools = Join-Path $root 'jeb-tools'
$idaTools = Join-Path $root 'ida-tools'
$jebHome = Join-Path $root 'jeb'
$idaHome = 'C:\Users\20484\ida95'
$logDir = Join-Path $PSScriptRoot 'logs'
New-Item -ItemType Directory -Force $logDir | Out-Null
$nexusDir = Join-Path $env:APPDATA 'Hex-Rays\IDA Pro\nexus\instances'

function Test-Port([int]$p) {
  [bool](Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue)
}

function Wait-Port([int]$p, [int]$seconds, [string]$what) {
  $deadline = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $deadline) {
    if (Test-Port $p) { Write-Host ("  [ok]   {0} listening on {1}" -f $what, $p); return $true }
    Start-Sleep -Milliseconds 800
  }
  Write-Host ("  [fail] {0} did not open port {1} in {2}s - see logs" -f $what, $p, $seconds)
  return $false
}

function Clear-StaleNexus {
  if (-not (Test-Path $nexusDir)) { return }
  Get-ChildItem $nexusDir -Filter *.json -ErrorAction SilentlyContinue | ForEach-Object {
    $j = $null
    try { $j = Get-Content $_.FullName -Raw | ConvertFrom-Json } catch { }
    $alive = $false
    if ($j -and $j.pid) { $alive = [bool](Get-Process -Id $j.pid -ErrorAction SilentlyContinue) }
    if (-not $alive) {
      $base = $_.FullName -replace '\.json$', ''
      Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue
      Remove-Item "$base.lock" -Force -ErrorAction SilentlyContinue
      Write-Host ("  [clean] stale IDA session record: {0}" -f $_.Name)
    }
  }
}

. "$PSScriptRoot\ui.ps1"

Write-Host '== 1/6 JEB MCP =='
# 8425(GUI,33 工具含 open_project) 优先复用；都没有才动手。默认走 headless 9425：
# GUI 那条要抢前台 + 发 F10/方向键，无人值守时是危险动作，只有显式不加 -HeadlessJeb
# 且没有等价 GUI 时才尝试。
$jebGui = Test-Port 8425
$jebHead = Test-Port 9425
if ($JebPort -gt 0) {
  if (Test-Port $JebPort) { Write-Host ("  [skip] {0} already listening" -f $JebPort) }
  elseif ($HeadlessJeb -or $JebPort -eq 9425) {
    Start-Process -FilePath (Join-Path $jebTools 'jebmcp.cmd') -ArgumentList "$JebPort" `
      -WorkingDirectory $jebTools -WindowStyle Hidden `
      -RedirectStandardOutput (Join-Path $logDir 'jeb-mcp.log') `
      -RedirectStandardError (Join-Path $logDir 'jeb-mcp.err.log') | Out-Null
    Wait-Port $JebPort 90 'JEB MCP' | Out-Null
  }
  else {
    Write-Host '  [gui] 走 GUI 托管（含 open_project）'
    & pwsh -NoProfile -File (Join-Path $jebTools 'jeb-gui-mcp.ps1') -Port $JebPort -TimeoutSec 150
    if (-not (Test-Port $JebPort)) { Write-Warning "  JEB GUI MCP 未就绪（端口 $JebPort）" }
  }
}
elseif ($jebGui) {
  Write-Host '  [skip] JEB GUI MCP 8425 already listening（33 工具）'
}
elseif ($jebHead) {
  Write-Host '  [skip] JEB headless MCP 9425 already listening（27 工具）'
}
elseif ($HeadlessJeb) {
  Start-Process -FilePath (Join-Path $jebTools 'jebmcp.cmd') -ArgumentList '9425' `
    -WorkingDirectory $jebTools -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $logDir 'jeb-mcp.log') `
    -RedirectStandardError (Join-Path $logDir 'jeb-mcp.err.log') | Out-Null
  Wait-Port 9425 90 'JEB MCP (headless)' | Out-Null
}
else {
  # 默认也走 headless：GUI 的按键自动化需要前台独占，不适合当默认路径。
  # 要 33 工具（open_project/run_script）就显式 .\mcp-up.ps1 -JebPort 8425。
  Write-Host '  [headless] 默认不抢前台，起 9425；要 GUI 托管请 -JebPort 8425'
  Start-Process -FilePath (Join-Path $jebTools 'jebmcp.cmd') -ArgumentList '9425' `
    -WorkingDirectory $jebTools -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $logDir 'jeb-mcp.log') `
    -RedirectStandardError (Join-Path $logDir 'jeb-mcp.err.log') | Out-Null
  Wait-Port 9425 90 'JEB MCP (headless)' | Out-Null
}

Write-Host '== 2/6 jadx MCP =='
# 插件绑在 jadx-gui 进程里，单独起不来；桥是独立 python。桥没起但插件在听，补桥即可。
if ($NoJadx) {
  Write-Host '  [skip] -NoJadx'
}
elseif (Test-Port 18651) {
  Write-Host '  [skip] jadx MCP bridge 18651 already listening'
}
elseif (-not (Test-Port 18650)) {
  Write-Host '  [warn] jadx-gui 插件 18650 没起；先开 jadx-gui 载入一个 APK 再跑本脚本'
}
else {
  $srv = 'C:\Users\20484\tools\jadx-mcp-server\jadx-mcp-server\jadx_mcp_server.py'
  if (Test-Path $srv) {
    # 坑：jadx-gui 不带 APK 启动时插件照样绑 18650 并回 200，但 get_all_classes 是空、
    # get_android_manifest 报 "AndroidManifest.xml not found"。只有真载入项目后工具才有内容。
    # 又：Start-Process -ArgumentList 不做引号处理，含空格的 APK 路径必须自己加引号，
    # 否则 "Default Project" 会被拆成两个参数，jadx 静默忽略、窗口停在 *Default。
    Write-Host '  [note] jadx-gui 需载入一个 APK 才有内容（不带 APK 启动插件也会绑 18650）'
    Start-Process -FilePath 'D:\python.exe' `
      -ArgumentList @($srv, '--http', '--port', '18651', '--jadx-port', '18650') `
      -WorkingDirectory (Split-Path $srv -Parent) -WindowStyle Hidden `
      -RedirectStandardOutput (Join-Path $logDir 'jadx-mcp.log') `
      -RedirectStandardError (Join-Path $logDir 'jadx-mcp.err.log') | Out-Null
    Wait-Port 18651 60 'jadx MCP bridge' | Out-Null
  }
  else { Write-Warning "  jadx bridge not found: $srv" }
}

Write-Host '== 3/6 Binary Ninja MCP =='
# 24642 是 BN 6.0 原生 MCP（settings.json: ui.mcp.enabled=true），24643 是
# bn_mcp_bridge 插件。两者同在 BN 进程里，所以拉一次 GUI 应该两个都起来。
if ($NoBn) {
  Write-Host '  [skip] -NoBn'
}
elseif ((Test-Port 24642) -and (Test-Port 24643)) {
  Write-Host '  [skip] BN 24642/24643 already listening'
}
else {
  $bnExe = 'C:\Users\20484\Documents\Default Project\bn_personal\binaryninja.exe'
  if (-not (Get-Process binaryninja -ErrorAction SilentlyContinue)) {
    if (Test-Path $bnExe) {
      Start-Process -FilePath $bnExe -WorkingDirectory (Split-Path $bnExe -Parent) `
        -RedirectStandardOutput (Join-Path $logDir 'bn.log') `
        -RedirectStandardError (Join-Path $logDir 'bn.err.log') | Out-Null
      Wait-Port 24642 120 'Binary Ninja MCP' | Out-Null
    }
    else { Write-Warning "  Binary Ninja not found: $bnExe" }
  }
  else { Write-Host '  [warn] BN 在跑但端口没开 —— 检查 ui.mcp.enabled 与 bn_mcp_bridge 插件' }
}

Write-Host '== 4/6 Burp MCP =='
if ($NoBurp) {
  Write-Host '  [skip] -NoBurp'
}
elseif (Test-Port 9876) {
  Write-Host '  [skip] Burp MCP 9876 already listening'
}
else {
  $burpDir = 'C:\Users\20484\Desktop\逆向工具\BurpSuite V2026.10.1'
  $burpBat = Join-Path $burpDir 'Burp Suite_EN.bat'
  if (Test-Path $burpBat) {
    Start-Process -FilePath $burpBat -WorkingDirectory $burpDir -WindowStyle Minimized `
      -RedirectStandardOutput (Join-Path $logDir 'burp.log') `
      -RedirectStandardError (Join-Path $logDir 'burp.err.log') | Out-Null
    Wait-Port 9876 180 'Burp MCP' | Out-Null
  }
  else { Write-Warning "  Burp launcher not found: $burpBat" }
}

Write-Host '== 5/6 IDA MCP =='
Clear-StaleNexus
if (Test-Port $IdaPort) {
  Write-Host ("  [skip] {0} already listening" -f $IdaPort)
}
else {
  Start-Process -FilePath (Join-Path $idaTools 'ida-mcp.cmd') -ArgumentList "$IdaPort" `
    -WorkingDirectory $idaTools -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $logDir 'ida-mcp.log') `
    -RedirectStandardError (Join-Path $logDir 'ida-mcp.err.log') | Out-Null
  Wait-Port $IdaPort 180 'IDA MCP' | Out-Null
}

Write-Host '== 6/6 IDA GUI =='
if ($NoIdaGui) {
  Write-Host '  [skip] -NoIdaGui'
}
elseif (Get-Process ida -ErrorAction SilentlyContinue) {
  Write-Host '  [skip] IDA GUI already running'
}
elseif (-not (Test-Path $IdaDb)) {
  Write-Host ("  [warn] database not found: {0}" -f $IdaDb)
}
else {
  # same rule as the servers: hand IDA files, not pipes, or this shell never exits
  # -Opdb:off stops the "Load PDB file ... from the Microsoft Symbol Server?" modal
  $guiLog = Join-Path $logDir 'ida-gui.log'
  $guiPluginLog = Join-Path $logDir 'ida-plugins.log'

  # A crashed/killed IDA leaves .id0/.id1/.id2/.nam/.til next to the packed .i64 and
  # the next start stacks TWO "Please confirm" dialogs. The packed .i64 is the
  # authoritative copy in this setup, so park the leftovers instead of answering.
  $base = $IdaDb -replace '\.i64$', ''
  $left = @(Get-ChildItem "$base.id0", "$base.id1", "$base.id2", "$base.nam", "$base.til" -ErrorAction SilentlyContinue)
  if ($left.Count -gt 0 -and (Test-Path $IdaDb)) {
    $park = Join-Path (Split-Path $IdaDb -Parent) ('_crash_leftovers_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
    New-Item -ItemType Directory -Force $park | Out-Null
    foreach ($f in $left) { Move-Item $f.FullName $park -Force -ErrorAction SilentlyContinue }
    Write-Host ("  [park] moved {0} unpacked db file(s) aside -> {1}" -f $left.Count, (Split-Path $park -Leaf))
  }

  Start-Process -FilePath (Join-Path $idaHome 'ida.exe') -ArgumentList '-Opdb:off', "-L`"$guiPluginLog`"", "`"$IdaDb`"" `
    -WorkingDirectory (Split-Path $IdaDb -Parent) `
    -RedirectStandardOutput $guiLog -RedirectStandardError (Join-Path $logDir 'ida-gui.err.log') | Out-Null
  $deadline = (Get-Date).AddSeconds(180)
  $ready = $false
  $relaunched = $false
  while ((Get-Date) -lt $deadline -and -not $ready) {
    Start-Sleep -Seconds 2
    # a hard-killed IDA reopens with a modal "database was not closed properly"
    # warning; unanswered it never finishes loading, so click it away.
    try { $null = Dismiss-IdaModal } catch { }
    $rec = Get-ChildItem $nexusDir -Filter *.json -ErrorAction SilentlyContinue | Where-Object {
      $x = $null; try { $x = Get-Content $_.FullName -Raw | ConvertFrom-Json } catch { }
      $x -and (Get-Process -Id $x.pid -ErrorAction SilentlyContinue)
    } | Select-Object -First 1
    if ($rec) { $ready = $true; break }
    # IDA died instead of loading (bad idb after a hard kill): rebuild from the binary once
    if (-not $relaunched -and -not (Get-CimInstance Win32_Process -Filter "Name='ida.exe'" -ErrorAction SilentlyContinue)) {
      $bin = $IdaDb -replace '\.i64$', ''
      if (Test-Path $bin) {
        Write-Host ('  [retry] IDA exited while loading; reopening the binary to rebuild the idb')
        Start-Process -FilePath (Join-Path $idaHome 'ida.exe') -ArgumentList '-Opdb:off', "`"$bin`"" `
          -WorkingDirectory (Split-Path $bin -Parent) `
          -RedirectStandardOutput $guiLog -RedirectStandardError (Join-Path $logDir 'ida-gui.err.log') | Out-Null
        $relaunched = $true
      }
    }
  }
  if ($ready) { Write-Host '  [ok]   IDA GUI registered in the nexus mesh' }
  else { Write-Host '  [warn] IDA GUI started but no live session record yet' }
}

Write-Host ''
& (Join-Path $PSScriptRoot 'mcp-status.ps1') -JebPort $JebPort -IdaPort $IdaPort
# hard exit: the UIAutomation/COM bits loaded above can keep the runspace alive
[System.Environment]::Exit(0)

