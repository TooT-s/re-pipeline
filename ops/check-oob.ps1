# 网站 / API 红队的开工前检查:OOB 能不能取证 + 侦察链在不在
#
# 为什么先查这个:
#   红队里盲 SSRF / 盲 XSS / 盲 XXE 是最高危、也最常见的一类,而它们**必须有带外回连才算证据**。
#   Burp CE 没有 Collaborator,所以替代品 interactsh-client 就是这条链的地基。
#   没有它,这一类漏洞不是"难打",是**打不了也证不了**。
#
# 这里验两件事:
#   1. 带外回连的**捕获机制**可用(纯本地,离线也能验)—— 起一个 loopback 监听,
#      发一个带唯一 marker 的请求过去,确认监听端真的把这串字节读到了。
#      用 TCP backlog 让单线程也能完成"先 connect 再 accept",不依赖并发。
#   2. 工具**在不在**(WSL 的 ProjectDiscovery 链 + interactsh-client)。
#      只查存在性与路径,不联网 —— 所以离线时结果依然可信。
#
# 用法:
#   .\check-oob.ps1          # 输出 local=CAPTURED|interactsh=OK|tools=8/8
#   .\check-oob.ps1 -Json
#
# 退出码:0 捕获成功 / 1 捕获失败
# 注意:interactsh 与 tools 的状态是**信息项**,不影响退出码 —— 但它们会进 gate 的断言,
#       所以缺了会在回归里红,而不是在这里崩。

[CmdletBinding()]
param(
  [switch]$Json,
  [switch]$Live,
  [string]$OobToken
)

$ErrorActionPreference = 'Stop'

# ── 1. 本地带外捕获证明(离线安全) ────────────────────────────────────────
$marker = [guid]::NewGuid().ToString('n')
$listener = $null
$client = $null
$server = $null
$local = 'NOT-CAPTURED'
try {
  $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
  $listener.Start()
  $port = [int]$listener.LocalEndpoint.Port

  # connect 由内核 backlog 完成,不需要并发 accept
  $client = [Net.Sockets.TcpClient]::new()
  $client.Connect([Net.IPAddress]::Loopback, $port)
  $req = "GET /oob-$marker HTTP/1.1`r`nHost: 127.0.0.1:$port`r`nUser-Agent: revidence-oob`r`nConnection: close`r`n`r`n"
  $bytes = [Text.Encoding]::ASCII.GetBytes($req)
  $stream = $client.GetStream()
  $stream.Write($bytes, 0, $bytes.Length)
  $stream.Flush()

  $deadline = (Get-Date).AddSeconds(5)
  while (-not $listener.Pending() -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 50 }
  if ($listener.Pending()) {
    $server = $listener.AcceptTcpClient()
    $server.ReceiveTimeout = 5000
    $buf = New-Object byte[] 2048
    $n = $server.GetStream().Read($buf, 0, $buf.Length)
    $seen = [Text.Encoding]::ASCII.GetString($buf, 0, $n)
    if ($seen -match [regex]::Escape($marker)) { $local = 'CAPTURED' }
  }
}
catch {
  $local = 'ERROR:' + $_.Exception.Message.Substring(0, [Math]::Min(60, $_.Exception.Message.Length))
}
finally {
  foreach ($x in @($server, $client, $listener)) { try { $x.Close() } catch { } }
  try { $listener.Stop() } catch { }
}

# ── 2. 工具存在性(离线可判,不联网) ─────────────────────────────────────
$inter = 'MISSING'
$toolCount = 0
$toolTotal = 8
$toolPath = @{}
$probe = 'for t in subfinder httpx katana dnsx naabu nuclei ffuf interactsh-client; do p=$(command -v $t || ls /root/go/bin/$t 2>/dev/null); if [ -n "$p" ]; then echo "$t=$p"; else echo "$t=MISSING"; fi; done'
try {
  $out = wsl -d Debian -e bash -lc $probe 2>$null | Out-String
  foreach ($line in ($out -split "`n")) {
    $line = $line.Trim()
    if ($line -match '^([a-z0-9\-]+)=(.+)$') {
      $name = $matches[1]; $path = $matches[2]
      if ($path -ne 'MISSING') { $toolCount++; $toolPath[$name] = $path }
    }
  }
  if ($toolPath.ContainsKey('interactsh-client')) { $inter = 'OK' }
}
catch {
  # WSL 不可用:工具状态 unknown,不是 0
  $inter = 'UNKNOWN'
  $toolCount = -1
}

$result = [ordered]@{
  local      = $local
  interactsh = $inter
  tools      = if ($toolCount -lt 0) { 'UNKNOWN' } else { "$toolCount/$toolTotal" }
  oob        = 'NOT-TESTED'
  detail     = ''
  paths      = $toolPath
}

# ── 3. 真实 OOB 往返(-Live) ──────────────────────────────────────────────
# 为什么单列一档:interactsh-client「装着」不等于「能用」。
# 2026-11-03 实测:oast.pro 连接被重置(国内网络常态),interactsh 注册不上,
# 但 webhook.site 往返正常。所以"存在性"和"可用性"必须分开验,否则又是一次静默失真。
if ($Live) {
  # webhook.site 对「建 token」限流(实测 429)。所以:优先复用已有 token,
  # 只在自己没有 token 时才去建 —— 否则每次都 429,会被误报成"不可达"。
  $tokenFile = Join-Path $PSScriptRoot '.oob-token'
  $uuid = $OobToken
  if (-not $uuid -and (Test-Path $tokenFile)) { $uuid = (Get-Content $tokenFile -Raw).Trim() }
  try {
    if (-not $uuid) {
      $token = Invoke-RestMethod 'https://webhook.site/token' -Method Post -TimeoutSec 12 -ErrorAction Stop
      $uuid = $token.uuid
      if ($uuid) { $uuid | Set-Content $tokenFile -Encoding ASCII }
    }
    $markerLive = 'oob-' + [guid]::NewGuid().ToString('n').Substring(0, 12)
    $target = "https://webhook.site/$uuid/$markerLive"
    Invoke-WebRequest $target -UseBasicParsing -TimeoutSec 12 -ErrorAction Stop | Out-Null
    Start-Sleep -Seconds 3
    $hits = Invoke-RestMethod ("https://webhook.site/token/$uuid/requests?sorting=newest") -TimeoutSec 12 -ErrorAction Stop
    $matched = @($hits.data | Where-Object { $_.url -match [regex]::Escape($markerLive) }).Count
    $result.oob = if ($matched -ge 1) { 'OK' } elseif (@($hits.data).Count -gt 0) { 'UNMATCHED' } else { 'NO-HIT' }
  }
  catch {
    $code = $null
    if ($_.Exception.Response) { $code = $_.Exception.Response.StatusCode.value__ }
    $result.oob = switch ($code) {
      429     { 'RATE-LIMITED' }   # 通道可达,只是被限流 —— 不是不可达
      $null   { 'UNREACHABLE' }
      default { "HTTP-$code" }
    }
  }
}

$result.detail = if ($toolCount -lt 0) { "local=$local|interactsh=$inter|tools=UNKNOWN" }
                 else { "local=$local|interactsh=$inter|tools=$toolCount/$toolTotal" }
if ($Live) { $result.detail += "|oob=$($result.oob)" }

if ($Json) { $result | ConvertTo-Json -Compress -Depth 4 }
else { $result.detail }
exit $(if ($local -eq 'CAPTURED') { 0 } else { 1 })
