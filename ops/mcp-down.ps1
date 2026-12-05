# Tear down the reversing stack without leaving a "database was not closed
# properly" mess behind.
#
# Order matters:
#   1. ask the running IDA GUI to quit through its own MCP (ida_pro.qexit), so the
#      .i64 gets packed again -> no "Please confirm / unpacked database" modal next start
#   2. fall back to WM_CLOSE, then to a hard kill
#   3. stop the MCP servers last
#
# usage:
#   .\mcp-down.ps1               # everything
#   .\mcp-down.ps1 -KeepIdaGui   # MCP servers only
param(
  [int]$JebPort = 8425,
  [int]$IdaPort = 8737,
  [switch]$KeepIdaGui
)

$root = Split-Path $PSScriptRoot -Parent
$probe = Join-Path $root 'jeb-tools\mcp.ps1'
$nexusDir = Join-Path $env:APPDATA 'Hex-Rays\IDA Pro\nexus\instances'

. "$PSScriptRoot\ui.ps1"

function Test-Port([int]$p) {
  [bool](Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue)
}

function Stop-Port([int]$p, [string]$name) {
  $conns = Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue
  if (-not $conns) { Write-Host ("  [skip] {0} already down" -f $name); return }
  foreach ($procId in ($conns | Select-Object -ExpandProperty OwningProcess -Unique)) {
    $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if ($proc) {
      Write-Host ("  [kill] {0} pid={1} ({2})" -f $name, $procId, $proc.ProcessName)
      Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
    }
  }
  if ($name -eq 'IDA MCP') {
    # uvx -> uv -> python chain: drop the launchers too
    Get-Process uvx, uv -ErrorAction SilentlyContinue | ForEach-Object {
      if ($_.StartTime -lt (Get-Date).AddMinutes(-1)) { return }
      Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
  }
}

function Clear-StaleSessions {
  # session records whose process is gone (and leftover .lock files) must not
  # outlive the run, otherwise the MCP server keeps pointing at dead instances
  Get-ChildItem $nexusDir -Filter *.json -ErrorAction SilentlyContinue | ForEach-Object {
    $j = $null
    try { $j = Get-Content $_.FullName -Raw | ConvertFrom-Json } catch { }
    if (-not $j -or -not (Get-Process -Id $j.pid -ErrorAction SilentlyContinue)) {
      $base = $_.FullName -replace '\.json$', ''
      Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue
      Remove-Item "$base.lock" -Force -ErrorAction SilentlyContinue
      Write-Host ("  [clean] stale session record {0}" -f $_.Name)
    }
  }
}

function Stop-IdaGui {
  $gui = @(Get-Process ida -ErrorAction SilentlyContinue)
  if (-not $gui) {
    Write-Host '  [skip] no IDA GUI running'
    # an IDA that died on its own still leaves an unpacked database behind;
    # say so, the next mcp-up.ps1 answers the confirm dialog for you
    $idb = Get-ChildItem (Join-Path $root 'ida-tests') -Filter '*.id0' -ErrorAction SilentlyContinue
    if ($idb) {
      Write-Host ("  [warn] unpacked database leftovers: {0} - next start will ask, up.ps1 answers automatically" -f $idb.Name)
    }
    Clear-StaleSessions
    return
  }

  # 1) let IDA quit itself through MCP so it packs the database
  if (Test-Port $IdaPort) {
    $rec = Get-ChildItem $nexusDir -Filter *.json -ErrorAction SilentlyContinue | Where-Object {
      $x = $null; try { $x = Get-Content $_.FullName -Raw | ConvertFrom-Json } catch { }
      $x -and $x.backend -eq 'gui' -and (Get-Process -Id $x.pid -ErrorAction SilentlyContinue)
    } | Select-Object -First 1
    if ($rec) {
      $target = $null
      try { $target = (Get-Content $rec.FullName -Raw | ConvertFrom-Json).exe_path } catch { }
      if ($target -and (Test-Path $target)) {
        Write-Host ("  [mcp] asking IDA to quit cleanly: {0}" -f (Split-Path $target -Leaf))
        $openArgs = @{ path = $target } | ConvertTo-Json -Compress
        & pwsh -NoProfile -File $probe -Port $IdaPort -Tool open_database -Arguments $openArgs 2>$null | Out-Null
        $quitArgs = @{ code = "import ida_pro`nida_pro.qexit(0)" } | ConvertTo-Json -Compress
        & pwsh -NoProfile -File $probe -Port $IdaPort -Tool execute_python -Arguments $quitArgs 2>$null | Out-Null
      }
    }
  }

  foreach ($p in $gui) {
    $deadline = (Get-Date).AddSeconds(45)
    while (-not $p.HasExited -and (Get-Date) -lt $deadline) {
      # IDA may stop on "Save database" while packing; answer it (Pack database (Store) + Save)
      try { Dismiss-IdaModal | Out-Null } catch { }
      Start-Sleep -Milliseconds 700
    }
    if ($p.HasExited) { Write-Host ("  [exit] ida pid={0} closed cleanly" -f $p.Id); continue }

    # 2) polite WM_CLOSE
    try { $p.CloseMainWindow() | Out-Null } catch { }
    $deadline = (Get-Date).AddSeconds(20)
    while (-not $p.HasExited -and (Get-Date) -lt $deadline) {
      try { Dismiss-IdaModal | Out-Null } catch { }
      Start-Sleep -Milliseconds 700
    }
    if ($p.HasExited) { Write-Host ("  [exit] ida pid={0} closed via WM_CLOSE" -f $p.Id); continue }

    # 3) last resort
    Write-Host ("  [kill] ida pid={0} did not close; forcing" -f $p.Id)
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
  }

  foreach ($p in @(Get-Process idat -ErrorAction SilentlyContinue)) {
    Write-Host ("  [kill] idat pid={0} (headless worker)" -f $p.Id)
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
  }
  Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match 'ida-mcp|ida_mcp|idalib' } | ForEach-Object {
      Write-Host ("  [kill] python pid={0} (ida-mcp worker)" -f $_.ProcessId)
      Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }

  # drop session records whose process is gone
  Clear-StaleSessions
}

if (-not $KeepIdaGui) {
  Write-Host '--- stopping IDA GUI (clean exit first) ---'
  Stop-IdaGui
}

Write-Host '--- stopping MCP servers ---'
Stop-Port $IdaPort 'IDA MCP'
Stop-Port $JebPort 'JEB MCP'

Start-Sleep -Seconds 2
Write-Host ''
& (Join-Path $PSScriptRoot 'mcp-status.ps1') -JebPort $JebPort -IdaPort $IdaPort
