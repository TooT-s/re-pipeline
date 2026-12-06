<#
# 逆向证据台账(revidence)—— 把"只报能证明的"落成可执行的流程

来源:`REA` 的证据信封 + `craft-anything` 的量化验收,各抄一半,改造成本机可用的小工具。
设计目标只有四个,全部来自实测踩坑:

1. **每条结论带出处** —— subject 摘要 + provider + operation + confidence + authority。
   没有这层,`VIP破解报告.md` 里"经分析确认"这种话就没法被复核。
2. **`unknown ≠ none`** —— 做不到就写 `unknown`,严禁静默空数组。
   REA 的 IDA 适配器把 callers 标成 `unknown` 而不是 `[]`,这是它最值得抄的一点
   (虽然代价是能力被裁窄,见 `awesome-re-intake.md`)。
3. **capped 必须自曝** —— 列表被截断就叫出来 `500 of at least 1000`。
   craft 的 `tokens_truncated: true` / `coverage: partial` 就是干这个的。
4. **验收可重放** —— 结论写成可执行断言,今天 pass 明天能再跑一遍。

用法:

    # 跑一套断言,写 evidence/*.json + *.md,全 pass 退出码 0
    .\revidence.ps1 gate .\cases\mcp-stack-health.json

    # 单条命令记一笔证据
    .\revidence.ps1 run -Subject C:\path\app.apk -Operation "zip flags" `
        -Provider "python zipfile" -Confidence observed -Authority original-files `
        -Command "python -c '...'"

    # 重放最近一次
    .\revidence.ps1 show

安全边界:case 文件里的 `command` 由本机 pwsh 执行,只放你自己写的用例,别拿别人的 JSON 跑。
输出目录默认 `ops\evidence\`。

authority 四级(照抄 REA 的语义,别自创):
  original-files   直接读了目标文件本身(最高)
  shipped-artifact 读的是工具/编译器自带产物(如 IDA 的 .i64、符号表)
  observed         运行时观测(调试器、抓包、frida)
  inferred         推理得出(最弱,必须给理由)
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory = $true, Position = 0)]
  [ValidateSet('gate', 'run', 'show', 'report', 'diff', 'exec', 'triage', 'flutter')]
  [string]$Verb,

  [Parameter(Position = 1)]
  [string]$CaseFile,

  [string]$Other,

  [string]$Subject,
  [string]$Operation,
  [string]$Provider = 'unknown',
  [string]$ProviderVersion,
  [ValidateSet('original-files', 'shipped-artifact', 'observed', 'inferred')]
  [string]$Authority = 'original-files',
  [ValidateSet('observed', 'derived', 'inferred')]
  [string]$Confidence = 'observed',
  [string]$Command,
  [string]$OutDir,

  # exec: 从 tools.json 取工具,自动打标
  [string]$Tool,
  [string]$Args,
  [string]$Claim,
  [int]$TimeoutMs = 180000,
  [switch]$WithCapa
)

$ErrorActionPreference = 'Stop'
$opsRoot = Split-Path $PSScriptRoot -Parent
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot 'evidence' }
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Force -Path $OutDir | Out-Null }

# ── 工具函数 ────────────────────────────────────────────────────────────────

function Get-SafeName([string]$s) {
  # Windows 上 ':' 是 ADS 分隔符 —— 用它拼文件名会把证据写进备用数据流,
  # Get-ChildItem 看不见(2026-11-03 实测踩到:exec:reaudit-….json 变成了 0 字节 exec 的 ADS)。
  if (-not $s) { return 'unnamed' }
  $bad = [regex]::Escape('<>:"/\|?*')
  $safe = [regex]::Replace($s, "[$bad]", '-')
  $safe = [regex]::Replace($safe, '[\x00-\x1f]', '')
  return $safe.Trim(' ', '.')
}

function Get-Sha256([string]$p) {  if (-not $p -or -not (Test-Path -LiteralPath $p)) { return $null }
  try { return (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower() } catch { return $null }
}

function New-EvidenceId {
  $bytes = New-Object byte[] 8
  [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
  return 'ev_' + (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Invoke-CaseCommand([string]$cmd) {
  # 用独立 pwsh 跑,避免污染当前会话;输出与退出码一起回收。
  #
  # 2026-11-03:改用 -EncodedCommand(UTF-16LE base64)传脚本。
  # 起因:断言里带双引号时(如 "$($matches[1])/$($matches[2])"),经
  # Start-Process -ArgumentList 传 -Command 会被 Windows 命令行重新引用吃掉引号,
  # 命令被截断后仍"成功"退出,于是 observed 变成半截值(实测:6/1 变成 6)。
  # 那是静默失真,不是报错 —— 和本工具要治的病同源。EncodedCommand 让脚本
  # 完全不过命令行,彻底消除这一类。
  $tmp = [IO.Path]::GetTempFileName()
  try {
    $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    $psi = @{
      FilePath               = (Get-Process -Id $PID).Path
      ArgumentList           = @('-NoProfile', '-NonInteractive', '-EncodedCommand', $b64)
      RedirectStandardOutput = $tmp
      RedirectStandardError  = "$tmp.err"
      NoNewWindow            = $true
      PassThru               = $true
    }
    $proc = Start-Process @psi
    $proc.WaitForExit(120000) | Out-Null
    $stdout = if (Test-Path $tmp) { (Get-Content $tmp -Raw -ErrorAction SilentlyContinue) } else { '' }
    $stderr = if (Test-Path "$tmp.err") { (Get-Content "$tmp.err" -Raw -ErrorAction SilentlyContinue) } else { '' }
    return [pscustomobject]@{
      exit_code = $proc.ExitCode
      stdout    = ($stdout ?? '').Trim()
      stderr    = ($stderr ?? '').Trim()
    }
  }
  finally {
    Remove-Item $tmp, "$tmp.err" -Force -ErrorAction SilentlyContinue
  }
}

function Compare-Verdict($assertion, $run) {
  # 观测值取 stdout;断言可显式指定 source=stderr
  $src = if ($assertion.source -eq 'stderr') { $run.stderr } else { $run.stdout }
  $observed = ($src ?? '').Trim()
  if ($assertion.source -eq 'exit') { $observed = [string]$run.exit_code }

  $expect = [string]$assertion.expect
  $mode = if ($assertion.mode) { $assertion.mode } else { 'match' }

  $pass = switch ($mode) {
    'equal'         { $observed -eq $expect }
    'notequal'      { $observed -ne $expect }
    'match'         { $observed -match $expect }
    'notmatch'      { -not ($observed -match $expect) }
    'contains'      { $observed.Contains($expect) }
    'not_contains'  { -not $observed.Contains($expect) }
    'gt'            { [double]$observed -gt [double]$expect }
    'ge'            { [double]$observed -ge [double]$expect }
    'lt'            { [double]$observed -lt [double]$expect }
    'exit_equal'    { $run.exit_code -eq [int]$expect }
    'exit_nonzero'  { $run.exit_code -ne 0 }
    default         { throw "未知 mode: $mode" }
  }

  # 关键:命令本身没跑起来(非 0 退出且断言不是 exit_*)→ unknown,不是 fail
  $verdict = if ($pass) { 'pass' } else { 'fail' }
  if (-not $pass -and $run.exit_code -ne 0 -and $mode -notin @('exit_equal', 'exit_nonzero')) {
    $verdict = 'unknown'
  }

  return [pscustomobject]@{
    observed    = $observed
    verdict     = $verdict
    exit_code   = $run.exit_code
    stderr_head = if ($run.stderr.Length -gt 0) { $run.stderr.Substring(0, [Math]::Min(300, $run.stderr.Length)) } else { $null }
  }
}

function New-Envelope {
  param($caseObj, $assertionResults, [string]$subjectPath)
  [pscustomobject]@{
    evidence_id   = (New-EvidenceId)
    created       = (Get-Date -Format 'o')
    host          = "$env:COMPUTERNAME win32 x64"
    subject       = [pscustomobject]@{
      path   = $subjectPath
      sha256 = (Get-Sha256 $subjectPath)
      bytes  = if ($subjectPath -and (Test-Path -LiteralPath $subjectPath)) { (Get-Item -LiteralPath $subjectPath).Length } else { $null }
    }
    provider      = [pscustomobject]@{
      id      = if ($caseObj.provider) { $caseObj.provider } else { $Provider }
      version = if ($caseObj.provider_version) { $caseObj.provider_version } else { $ProviderVersion }
    }
    operation     = if ($caseObj.operation) { $caseObj.operation } else { $Operation }
    confidence    = if ($caseObj.confidence) { $caseObj.confidence } else { $Confidence }
    authority     = if ($caseObj.authority) { $caseObj.authority } else { $Authority }
    caps          = [pscustomobject]@{
      # returned/total 量的都是**记录**条数，与 ops/recli.py 的 caps 同义。
      # 2026-12-06 之前这里 returned 与 total 都是**断言**条数，而 Python 侧
      # returned 是断言数、total 是记录数 —— 两份参考实现让同一个字段名指向
      # 两个量，于是 "returned(断言) vs total(记录)" 被并排放着，
      # 任何「是否截断」的推导都不成立。断言数单独报 assertions。
      returned  = $caseObj.returned              # null = 未报
      total     = $caseObj.total                 # null = 未知,不是 0
      truncated = if ($null -ne $caseObj.truncated) { [bool]$caseObj.truncated } else { $null }
      assertions = @($assertionResults).Count
    }
    limitations   = @($caseObj.limitations)
    assertions    = $assertionResults
    verdict       = if (@($assertionResults | Where-Object { $_.verdict -eq 'fail' }).Count -gt 0) { 'fail' }
                    elseif (@($assertionResults | Where-Object { $_.verdict -eq 'unknown' }).Count -gt 0) { 'partial' }
                    else { 'pass' }
  }
}

function Write-Report($envelopes, [string]$path) {
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.AppendLine("# 证据台账 report")
  [void]$sb.AppendLine()
  [void]$sb.AppendLine("> 生成于 $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') · 由 ``ops\revidence.ps1`` 产出 · **unknown 表示未观测,不等于不存在**")
  [void]$sb.AppendLine()

  foreach ($e in $envelopes) {
    [void]$sb.AppendLine("## $($e.operation) — $($e.verdict.ToUpper())")
    [void]$sb.AppendLine()
    [void]$sb.AppendLine("| 项 | 值 |")
    [void]$sb.AppendLine("|---|---|")
    [void]$sb.AppendLine("| evidence_id | ``$($e.evidence_id)`` |")
    [void]$sb.AppendLine("| subject | $(if ($e.subject.path) { '`' + $e.subject.path + '`' } else { '(未提供 —— 本条不绑定到具体文件)' }) |")
    [void]$sb.AppendLine("| sha256 | $(if ($e.subject.sha256) { '`' + $e.subject.sha256 + '`' } else { '(无)' }) |")
    [void]$sb.AppendLine("| provider | $($e.provider.id) $($e.provider.version) |")
    [void]$sb.AppendLine("| confidence | **$($e.confidence)** |")
    [void]$sb.AppendLine("| authority | **$($e.authority)** |")
    if ($e.subject.sha256 -eq $null) { [void]$sb.AppendLine("| ⚠ | 目标不可读或未提供 → 本条结论无法绑定到具体文件 |") }
    [void]$sb.AppendLine()
    [void]$sb.AppendLine("| # | 断言 | 期望 | 实测 | 判定 |")
    [void]$sb.AppendLine("|---|---|---|---|---|")
    $i = 0
    foreach ($a in $e.assertions) {
      $i++
      $mark = switch ($a.verdict) { 'pass' { '✅ pass' } 'fail' { '❌ **fail**' } default { '❔ **unknown**' } }
      $obs = ([string]$a.observed) -replace '\|', '\|'
      if ($obs.Length -gt 90) { $obs = $obs.Substring(0, 90) + '…' }
      [void]$sb.AppendLine("| $i | $($a.claim) | ``$($a.expect)`` | ``$obs`` | $mark |")
    }
    [void]$sb.AppendLine()
    if ($e.limitations -and @($e.limitations).Count -gt 0) {
      [void]$sb.AppendLine("**局限**")
      foreach ($l in $e.limitations) { [void]$sb.AppendLine("- $l") }
      [void]$sb.AppendLine()
    }
    if (@($e.assertions | Where-Object { $_.verdict -eq 'unknown' }).Count -gt 0) {
      [void]$sb.AppendLine("> ⚠ 含 unknown 项:该断言**没有被观测到**,不能反推为否。需要时请单独补测。")
      [void]$sb.AppendLine()
    }
  }

  $utf8 = New-Object System.Text.UTF8Encoding($false)
  [IO.File]::WriteAllText($path, $sb.ToString(), $utf8)
}

# ── exec 支撑:工具注册表 + 直接执行 + 自动打标 ─────────────────────────────

function Get-ToolRegistry {
  $regPath = Join-Path $PSScriptRoot 'tools.json'
  if (-not (Test-Path $regPath)) { throw "缺 tools.json: $regPath" }
  return (Get-Content $regPath -Raw | ConvertFrom-Json).tools
}

function Invoke-ToolExact {
  # 直接起 exe(不经 pwsh),-ArgumentList 传单串 = 原样透传,不做再拆分/重引用
  param([string]$exe, [string]$argumentString, [int]$timeoutMs = 180000)
  if (-not (Test-Path -LiteralPath $exe)) { throw "可执行文件不存在: $exe" }
  $outFile = [IO.Path]::GetTempFileName()
  $errFile = [IO.Path]::GetTempFileName()
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try {
    $proc = Start-Process -FilePath $exe -ArgumentList $argumentString `
      -RedirectStandardOutput $outFile -RedirectStandardError $errFile `
      -NoNewWindow -PassThru
    if (-not $proc.WaitForExit($timeoutMs)) {
      try { $proc.Kill() } catch { }
      $sw.Stop()
      return [pscustomobject]@{
        exit_code = -1; stdout = ''; stderr = "timeout after ${timeoutMs}ms"
        duration_ms = $sw.ElapsedMilliseconds; timed_out = $true
      }
    }
    $sw.Stop()
    $stdout = if (Test-Path $outFile) { [IO.File]::ReadAllText($outFile) } else { '' }
    $stderr = if (Test-Path $errFile) { [IO.File]::ReadAllText($errFile) } else { '' }
    return [pscustomobject]@{
      exit_code = $proc.ExitCode
      stdout = $stdout.Trim()
      stderr = $stderr.Trim()
      duration_ms = $sw.ElapsedMilliseconds
      timed_out = $false
    }
  }
  finally {
    Remove-Item $outFile, $errFile -Force -ErrorAction SilentlyContinue
  }
}

function Get-TextDigest([string]$text) {
  $bytes = [Text.Encoding]::UTF8.GetBytes($text ?? '')
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return (($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) -join '') }
  finally { $sha.Dispose() }
}

function Write-ExecEvidence {
  <#  把一次(或多次)工具调用写成 evidence 信封,并输出一份人读摘要。
      设计要点:每个 step 各自带 authority/confidence/limitations —— 一条证据里可以混多级权威。 #>
  param(
    [string]$op,
    [string]$subjectPath,
    [object[]]$steps,
    [string[]]$extraLimitations = @()
  )
  $eid = New-EvidenceId
  $sha = Get-Sha256 $subjectPath
  $bytes = if ($subjectPath -and (Test-Path -LiteralPath $subjectPath)) { (Get-Item -LiteralPath $subjectPath).Length } else { $null }

  $totalOut = 0; $truncated = $false
  foreach ($s in $steps) {
    if ($s.truncated) { $truncated = $true }
    if ($s.stdout_bytes) { $totalOut += $s.stdout_bytes }
  }

  $env = [pscustomobject]@{
    evidence_id  = $eid
    created      = (Get-Date -Format 'o')
    host         = "$env:COMPUTERNAME win32 x64"
    subject      = [pscustomobject]@{ path = $subjectPath; sha256 = $sha; bytes = $bytes }
    operation    = $op
    confidence   = if (@($steps).Count -gt 1) { 'derived' } else { ($steps[0].confidence) }
    authority    = if (@($steps).Count -gt 1) { 'shipped-artifact' } else { ($steps[0].authority) }
    caps         = [pscustomobject]@{ returned = @($steps).Count; total = $null; truncated = $truncated }
    limitations  = @($steps | ForEach-Object { $_.limitations }) + $extraLimitations | Where-Object { $_ } | Select-Object -Unique
    steps        = $steps
    assertions   = @()          # exec 不做断言比对;要断言用 gate
    verdict      = if (@($steps | Where-Object { $_.exit_code -ne 0 }).Count -gt 0) { 'partial' } else { 'pass' }
  }

  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
  $jsonPath = Join-Path $OutDir ("{0}-{1}.json" -f (Get-SafeName $env.operation), $stamp)
  ($env | ConvertTo-Json -Depth 10) | Set-Content $jsonPath -Encoding UTF8

  Write-Host ""
  Write-Host ("evidence : {0}" -f $jsonPath)
  Write-Host ("subject  : {0}" -f $(if ($sha) { $sha } else { '(未绑定文件)' }))

  $tbl = $steps | Select-Object @{n='step';e={$_.tool}}, @{n='exit';e={$_.exit_code}},
    @{n='ms';e={$_.duration_ms}}, @{n='authority';e={$_.authority}}, @{n='out(B)';e={$_.stdout_bytes}}, @{n='out_file';e={Split-Path $_.stdout_file -Leaf}}
  $tbl | Format-Table -AutoSize | Out-String -Width 140 | Write-Host
  return $env
}

# ── 主流程 ──────────────────────────────────────────────────────────────────

switch ($Verb) {

  'gate' {
    if (-not $CaseFile -or -not (Test-Path $CaseFile)) { throw "需要 -CaseFile <path.json>" }
    $case = Get-Content $CaseFile -Raw | ConvertFrom-Json
    if (-not $case.assertions) { throw "case 文件里没有 assertions" }

    $subjectPath = $case.subject
    $results = @()
    $n = 0
    foreach ($a in $case.assertions) {
      $n++
      Write-Host ("  [{0}/{1}] {2}" -f $n, @($case.assertions).Count, $a.claim) -NoNewline
      try {
        $run = Invoke-CaseCommand $a.command
        $v = Compare-Verdict $a $run
        $verdict = $v.verdict
        Write-Host ("  -> {0}" -f $verdict.ToUpper())
      }
      catch {
        # 命令本身炸了:unknown,不是 fail
        $v = [pscustomobject]@{ observed = $null; verdict = 'unknown'; exit_code = $null; stderr_head = $_.Exception.Message }
        $verdict = 'unknown'
        Write-Host "  -> UNKNOWN"
      }
      $results += [pscustomobject]@{
        claim     = $a.claim
        mode      = if ($a.mode) { $a.mode } else { 'match' }
        expect    = [string]$a.expect
        observed  = $v.observed
        verdict   = $verdict
        exit_code = $v.exit_code
        command   = $a.command
        stderr    = $v.stderr_head
      }
    }

    $env = New-Envelope $case $results $subjectPath
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $base = if ($case.name) { $case.name } else { [IO.Path]::GetFileNameWithoutExtension($CaseFile) }
    $base = Get-SafeName $base
    $jsonPath = Join-Path $OutDir "$base-$stamp.json"
    $mdPath = Join-Path $OutDir "$base-$stamp.md"
    ($env | ConvertTo-Json -Depth 8) | Set-Content $jsonPath -Encoding UTF8
    Write-Report @($env) $mdPath

    Write-Host ""
    Write-Host ("verdict   : " + $env.verdict.ToUpper())
    Write-Host ("evidence  : " + $jsonPath)
    Write-Host ("report    : " + $mdPath)
    Write-Host ("subject   : " + $(if ($env.subject.sha256) { $env.subject.sha256 } else { '(未绑定文件)' }))
    # fail → 1；partial（含任一条 unknown）→ 2；pass → 0
    # 2026-11-05 修：原实现只有 0/1，"全都测不到"与"全都通过"退出码相同（RE-STACK §9.1 缺陷 1）
    if ($env.verdict -eq 'fail') { exit 1 }
    if ($env.verdict -eq 'partial') { exit 2 }
    exit 0
  }

  'run' {
    if (-not $Command) { throw "需要 -Command" }
    if (-not $Operation) { throw "需要 -Operation" }
    $run = Invoke-CaseCommand $Command
    $results = @([pscustomobject]@{
        claim     = "命令成功执行"
        mode      = 'exit_equal'
        expect    = '0'
        observed  = [string]$run.exit_code
        verdict   = if ($run.exit_code -eq 0) { 'pass' } else { 'unknown' }
        exit_code = $run.exit_code
        command   = $Command
        stderr    = if ($run.stderr) { $run.stderr.Substring(0, [Math]::Min(300, $run.stderr.Length)) } else { $null }
      })
    $caseObj = [pscustomobject]@{
      operation  = $Operation
      limitations = @(
        '单条 run 不做断言比对,只固定命令与输出摘要;结论强度取决于 authority'
      )
    }
    $env = New-Envelope $caseObj $results $Subject
    $env | Add-Member -NotePropertyName command -NotePropertyValue $Command
    $env | Add-Member -NotePropertyName stdout_sha256 -NotePropertyValue (($run.stdout | Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($run.stdout))) -Algorithm SHA256).Hash.ToLower())
    $env | Add-Member -NotePropertyName stdout_preview -NotePropertyValue ($run.stdout.Substring(0, [Math]::Min(2000, $run.stdout.Length)))
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $path = Join-Path $OutDir "run-$stamp.json"
    ($env | ConvertTo-Json -Depth 8) | Set-Content $path -Encoding UTF8
    Write-Host ("evidence: $path")
    Write-Host ("verdict : " + $env.verdict.ToUpper())
    Write-Output $env.stdout_preview
    exit 0
  }

  'show' {
    $latest = Get-ChildItem $OutDir -Filter '*.json' -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $latest) { Write-Host "evidence 目录为空: $OutDir"; exit 0 }
    Write-Host ("latest: " + $latest.FullName)
    Get-Content $latest.FullName -Raw
    exit 0
  }

  'report' {
    $all = Get-ChildItem $OutDir -Filter '*.json' -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTime -Descending |
      ForEach-Object { Get-Content $_.FullName -Raw | ConvertFrom-Json }
    if (-not $all) { Write-Host "没有 evidence 可汇总"; exit 0 }
    $path = Join-Path $OutDir ("summary-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + ".md")
    Write-Report @($all) $path
    Write-Host ("summary: $path");
    exit 0
  }

  'exec' {
    # 单工具:跑一次,按 tools.json 的元数据自动打标并落证据。不用手写 case。
    if (-not $Tool) { throw "exec 需要 -Tool <id>;可用: $((Get-ToolRegistry).PSObject.Properties.Name -join ', ')" }
    if (-not $Subject) { throw "exec 需要 -Subject <目标文件>" }
    $reg = Get-ToolRegistry
    $def = $reg.$Tool
    if (-not $def) { throw "tools.json 里没有 '$Tool';可用: $(($reg.PSObject.Properties.Name) -join ', ')" }

    $argStr = if ($Args) { $Args -replace '\{subject\}', $Subject } else { '"{0}"' -f $Subject }
    $tmo = if ($def.timeoutMs) { [int]$def.timeoutMs } else { $TimeoutMs }
    Write-Host ("exec: {0} {1}" -f $Tool, $argStr)
    $r = Invoke-ToolExact -exe $def.exe -argumentString $argStr -timeoutMs $tmo

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $outPath = Join-Path $OutDir ("out-{0}-{1}.out" -f $Tool, $stamp)
    [IO.File]::WriteAllText($outPath, ($r.stdout ?? ''), (New-Object System.Text.UTF8Encoding($false)))

    $step = [pscustomobject]@{
      tool            = $Tool
      exe             = $def.exe
      args            = $argStr
      exit_code       = $r.exit_code
      duration_ms     = $r.duration_ms
      authority       = $def.authority
      confidence      = $def.confidence
      limitations     = @($def.limitations)
      stdout_file     = $outPath
      stdout_bytes    = ([Text.Encoding]::UTF8.GetByteCount($r.stdout ?? ''))
      stdout_sha256   = (Get-TextDigest $r.stdout)
      stdout_preview  = if (($r.stdout ?? '').Length -gt 2000) { $r.stdout.Substring(0, 2000) } else { $r.stdout }
      stderr_head     = if (($r.stderr ?? '').Length -gt 500) { $r.stderr.Substring(0, 500) } else { $r.stderr }
      timed_out       = $r.timed_out
      truncated       = ($r.stdout ?? '').Length -gt 2000
    }
    $claim = if ($Claim) { $Claim } else { "$Tool 执行成功" }
    $step | Add-Member -NotePropertyName claim -NotePropertyValue $claim -Force
    $step | Add-Member -NotePropertyName observed -NotePropertyValue $(
      if ($r.exit_code -eq 0) { "exit=0 bytes=$($step.stdout_bytes)" } else { "exit=$($r.exit_code)" }
    ) -Force

    $env = Write-ExecEvidence -op "exec:$Tool" -subjectPath $Subject -steps @($step)
    Write-Host ("verdict  : {0}" -f $env.verdict.ToUpper())
    Write-Host ""
    if ($step.stdout_preview) { Write-Output $step.stdout_preview }
    exit $(if ($r.exit_code -eq 0) { 0 } else { 1 })
  }

  'triage' {
    # 复合:快速分诊(不默认跑 capa,它首跑 ~27 s)。-WithCapa 才加。
    if (-not $CaseFile) { throw "triage 需要目标文件: triage <file> [-WithCapa]" }
    $target = $CaseFile
    if (-not (Test-Path -LiteralPath $target)) { throw "不存在: $target" }
    $reg = Get-ToolRegistry
    $steps = @()

    $plan = $null
    $ext = [IO.Path]::GetExtension($target).ToLowerInvariant()
    $isApk = $ext -in @('.apk', '.apks', '.xapk')
    if ($isApk) {
      # 2026-11-05 修：APK 之前走 `re-audit binary`，LIEF 直接报 "could not parse as
      # ELF/PE/Mach-O"，而 `rabin2 -I` 会把 ZIP 当可执行文件读出 bits/canary 这类假字段。
      # 改走 re-audit 的 APK 专用子命令：`apk`（manifest/权限/组件）+ `scan`（全量初筛）。
      $plan = @(
        @{ id = 'reaudit'; args = 'apk "{0}"' -f $target },
        @{ id = 'reaudit'; args = 'scan "{0}"' -f $target }
      )
    } else {
      $plan = @(
        @{ id = 'reaudit'; args = 'binary "{0}"' -f $target },
        @{ id = 'rabin2'; args = '-I "{0}"' -f $target }
      )
    }
    if ($WithCapa) { $plan += @{ id = 'capa'; args = '-q "{0}"' -f $target } }

    $i = 0
    foreach ($p in $plan) {
      $i++
      $def = $reg.($p.id)
      Write-Host ("  [{0}/{1}] {2} ..." -f $i, $plan.Count, $p.id) -NoNewline
      $r = Invoke-ToolExact -exe $def.exe -argumentString $p.args -timeoutMs ([int]($def.timeoutMs ?? $TimeoutMs))
      $stamp = Get-Date -Format 'HHmmss'
      $outPath = Join-Path $OutDir ("out-triage-{0}-{1}-{2}.out" -f $p.id, $stamp, $i)
      [IO.File]::WriteAllText($outPath, ($r.stdout ?? ''), (New-Object System.Text.UTF8Encoding($false)))
      Write-Host (" {0} ({1} ms)" -f $r.exit_code, $r.duration_ms)
      $steps += [pscustomobject]@{
        tool           = $p.id
        exe            = $def.exe
        args           = $p.args
        exit_code      = $r.exit_code
        duration_ms    = $r.duration_ms
        authority      = $def.authority
        confidence     = $def.confidence
        limitations    = @($def.limitations)
        stdout_file    = $outPath
        stdout_bytes   = ([Text.Encoding]::UTF8.GetByteCount($r.stdout ?? ''))
        stdout_sha256  = (Get-TextDigest $r.stdout)
        stdout_preview = if (($r.stdout ?? '').Length -gt 1200) { $r.stdout.Substring(0, 1200) } else { $r.stdout }
        stderr_head    = if (($r.stderr ?? '').Length -gt 400) { $r.stderr.Substring(0, 400) } else { $r.stderr }
        timed_out      = $r.timed_out
        truncated      = ($r.stdout ?? '').Length -gt 1200
      }
    }

    $env = Write-ExecEvidence -op 'triage' -subjectPath $target -steps $steps `
      -extraLimitations @('triage 是分诊不是结论:每条 step 的 authority 不同,别把派生结论当原始观察')

    # 人读摘要:只摘能进报告的那几行
    Write-Host ""
    Write-Host "=== 摘要 ==="
    $rab = $steps | Where-Object { $_.tool -eq 'rabin2' }
    if ($rab) {
      $t = Get-Content $rab.stdout_file -Raw -ErrorAction SilentlyContinue
      foreach ($k in 'arch', 'bits', 'canary', 'nx', 'pic', 'stripped', 'lang', 'os') {
        $m = [regex]::Match($t, "(?m)^$k\s+(.+)$")
        if ($m.Success) { Write-Host ("  {0,-10} {1}" -f $k, $m.Groups[1].Value.Trim()) }
      }
    }
    if ($isApk) {
      # APK:把 manifest 级结论与 scan 的 Finding 表原样摊开(这两条才是要看的东西)
      $apkStep = $steps | Where-Object { $_.args -match '^apk ' } | Select-Object -First 1
      if ($apkStep) {
        foreach ($line in (Get-Content $apkStep.stdout_file -Raw -ErrorAction SilentlyContinue) -split "`r?`n") {
          if ($line.Trim()) { Write-Host ("  " + $line.TrimEnd()) }
        }
      }
      $scanStep = $steps | Where-Object { $_.args -match '^scan ' } | Select-Object -First 1
      if ($scanStep) {
        $st = Get-Content $scanStep.stdout_file -Raw -ErrorAction SilentlyContinue
        $crit = ([regex]::Matches($st, 'CRITICAL:')).Count
        $med = ([regex]::Matches($st, 'MEDIUM:')).Count
        Write-Host ("  scan: CRITICAL={0} MEDIUM={1}（明细见 stdout_file）" -f $crit, $med)
      }
    }
    $rea = $steps | Where-Object { $_.tool -eq 'reaudit' }
    if ($rea) {
      $t = Get-Content $rea.stdout_file -Raw -ErrorAction SilentlyContinue
      $flags = [regex]::Matches($t, '(?m)^[|│]\s*([A-Za-z0-9/ ()]+?)\s*[|│]\s*(True|False)\s*[|│]')
      if ($flags.Count) {
        Write-Host "  mitigations:"
        foreach ($f in $flags) { Write-Host ("    {0,-16} {1}" -f $f.Groups[1].Value.Trim(), $f.Groups[2].Value) }
      }
    }

    # 冲突检测:两个工具对同一事实给相反答案时,不许挑一个写进报告。
    if ($rab -and $rea) {
      $rt = Get-Content $rab.stdout_file -Raw -ErrorAction SilentlyContinue
      $et = Get-Content $rea.stdout_file -Raw -ErrorAction SilentlyContinue
      $pairs = @(
        @{ fact = 'canary'; r = [regex]::Match($rt, '(?m)^canary\s+(true|false)'); e = [regex]::Match($et, '(?m)[|│]\s*Stack canary\s*[|│]\s*(True|False)') },
        @{ fact = 'nx';     r = [regex]::Match($rt, '(?m)^nx\s+(true|false)');         e = [regex]::Match($et, '(?m)[|│]\s*NX/DEP\s*[|│]\s*(True|False)') },
        @{ fact = 'pic';    r = [regex]::Match($rt, '(?m)^pic\s+(true|false)');        e = [regex]::Match($et, '(?m)[|│]\s*PIE/ASLR\s*[|│]\s*(True|False)') }
      )
      foreach ($p in $pairs) {
        if ($p.r.Success -and $p.e.Success) {
          $rv = $p.r.Groups[1].Value.ToLower()
          $ev = $p.e.Groups[1].Value.ToLower()
          if ($rv -ne $ev) {
            Write-Host ""
            Write-Host ("  ⚠ 冲突 {0}: rabin2={1} / reaudit={2} —— 两个工具结论相反,别单取一个" -f $p.fact, $rv, $ev)
          }
        }
      }
    }
    exit 0
  }

  'flutter' {
    # 复合:指纹 + aotopsy doctor 一次做完(指纹决定能不能解析)
    if (-not $CaseFile) { throw "flutter 需要 APK: flutter <app.apk>" }
    $apk = $CaseFile
    if (-not (Test-Path -LiteralPath $apk)) { throw "不存在: $apk" }
    $reg = Get-ToolRegistry
    $steps = @()
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $extractDir = Join-Path $env:TEMP ("flutterid-" + $stamp)

    # step1: 指纹(宽容 ZIP)
    $script = Join-Path $PSScriptRoot 'flutter-id.py'
    $pyArgs = '-X utf8 "{0}" "{1}" --json --extract "{2}"' -f $script, $apk, $extractDir
    Write-Host ("  [1/2] flutter-id.py ...") -NoNewline
    $r1 = Invoke-ToolExact -exe 'D:\python.exe' -argumentString $pyArgs -timeoutMs 120000
    Write-Host (" {0} ({1} ms)" -f $r1.exit_code, $r1.duration_ms)
    $out1 = Join-Path $OutDir ("out-flutter-id-{0}.json" -f $stamp)
    [IO.File]::WriteAllText($out1, ($r1.stdout ?? ''), (New-Object System.Text.UTF8Encoding($false)))
    $steps += [pscustomobject]@{
      tool = 'flutter-id'; exe = 'D:\python.exe'; args = $pyArgs
      exit_code = $r1.exit_code; duration_ms = $r1.duration_ms
      authority = 'original-files'; confidence = 'observed'
      limitations = @('指纹字段读自 ELF 与 ZIP 头,不证明运行时行为')
      stdout_file = $out1
      stdout_bytes = ([Text.Encoding]::UTF8.GetByteCount($r1.stdout ?? ''))
      stdout_sha256 = (Get-TextDigest $r1.stdout)
      stdout_preview = if (($r1.stdout ?? '').Length -gt 1200) { $r1.stdout.Substring(0, 1200) } else { $r1.stdout }
      stderr_head = $r1.stderr; timed_out = $r1.timed_out; truncated = $false
    }

    $fp = $null
    try { $fp = ($r1.stdout | ConvertFrom-Json) } catch { }

    # step2: aotopsy doctor(判断能否静态解析)
    $soPath = Join-Path $extractDir 'arm64-v8a-libapp.so'
    if (Test-Path -LiteralPath $soPath) {
      $def = $reg.aotopsy
      Write-Host ("  [2/2] aotopsy doctor ...") -NoNewline
      $r2r = Invoke-ToolExact -exe $def.exe -argumentString ('doctor "{0}"' -f $soPath) -timeoutMs 120000
      Write-Host (" {0} ({1} ms)" -f $r2r.exit_code, $r2r.duration_ms)
      $out2 = Join-Path $OutDir ("out-aotopsy-doctor-{0}.log" -f $stamp)
      [IO.File]::WriteAllText($out2, ($r2r.stdout ?? '') + "`n" + ($r2r.stderr ?? ''), (New-Object System.Text.UTF8Encoding($false)))
      $steps += [pscustomobject]@{
        tool = 'aotopsy-doctor'; exe = $def.exe; args = ('doctor "{0}"' -f $soPath)
        exit_code = $r2r.exit_code; duration_ms = $r2r.duration_ms
        authority = $def.authority; confidence = $def.confidence
        limitations = @($def.limitations)
        stdout_file = $out2
        stdout_bytes = ([Text.Encoding]::UTF8.GetByteCount($r2r.stdout ?? ''))
        stdout_sha256 = (Get-TextDigest $r2r.stdout)
        stdout_preview = (($r2r.stdout ?? '') + (($r2r.stderr ?? '')))
        stderr_head = $r2r.stderr; timed_out = $r2r.timed_out; truncated = $false
      }
    }

    $env = Write-ExecEvidence -op 'flutter' -subjectPath $apk -steps $steps `
      -extraLimitations @('doctor 只验快照头部;能静态解析要用 aotopsy meta 再确认一次')

    Write-Host ""
    Write-Host "=== 摘要 ==="
    if ($fp) {
      if ($fp.tolerant_zip -and @($fp.tolerant_zip).Count) {
        Write-Host "  ⚠ 宽容 ZIP:$(($fp.tolerant_zip | ForEach-Object { $_ }) -join '; ')"
      }
      foreach ($abi in ($fp.abis.PSObject.Properties.Name)) {
        $app = $fp.abis.$abi.'libapp.so'
        if ($app) {
          Write-Host ("  {0,-12} hash={1} kind={2} {3:N0} B" -f $abi, $app.snapshot_hash, $app.snapshot_kind, $app.bytes)
          if ($app.features) { Write-Host ("  {0,-12} features={1}" -f '', $app.features.Substring(0, [Math]::Min(110, $app.features.Length))) }
        }
      }
    }
    else { Write-Host "  (flutter-id 输出解析失败,原始输出见 $out1)" }
    exit 0
  }

  'diff' {
    # 两次 evidence 之间比什么:新增/消失的断言、pass↔fail 翻转、实测值变化。
    # 退化为"变化了没有",而是明确回答:这次改动有没有把某条结论打破。
    if (-not $CaseFile -or -not (Test-Path $CaseFile)) { throw "diff 需要两个 evidence 文件:diff <A.json> -Other <B.json>" }
    if (-not $Other -or -not (Test-Path $Other)) { throw "缺 -Other <B.json>" }
    $A = Get-Content $CaseFile -Raw | ConvertFrom-Json
    $B = Get-Content $Other -Raw | ConvertFrom-Json

    # exec/triage/flutter 的记录没有 assertions,内容在 steps 里。
    # 不归一化就会"比了 0 条 → 报无变化",那是假阴性(2026-11-03 实测踩到)。
    function Get-Comparable($e) {
      $out = @()
      foreach ($a in @($e.assertions)) {
        if ($a) { $out += [pscustomobject]@{ claim = [string]$a.claim; verdict = [string]$a.verdict; observed = [string]$a.observed } }
      }
      foreach ($s in @($e.steps)) {
        if ($s) {
          $v = if ($s.exit_code -eq 0) { 'pass' } else { 'fail' }
          $sha = if ($s.stdout_sha256) { $s.stdout_sha256.Substring(0, [Math]::Min(12, $s.stdout_sha256.Length)) } else { '-' }
          $out += [pscustomobject]@{ claim = ('step:' + $s.tool); verdict = $v; observed = ("exit=$($s.exit_code) sha=$sha") }
        }
      }
      return $out
    }

    $cmpA = @(Get-Comparable $A)
    $cmpB = @(Get-Comparable $B)
    if ($cmpA.Count -eq 0 -and $cmpB.Count -eq 0) {
      Write-Host "无可比对内容:两份记录既没有 assertions 也没有 steps" -ForegroundColor Yellow
      Write-Host "这条不是 pass —— 是 unknown(工具没比对任何东西)" -ForegroundColor Yellow
      exit 2
    }

    $mapA = @{}; foreach ($x in $cmpA) { $mapA[$x.claim] = $x }
    $mapB = @{}; foreach ($x in $cmpB) { $mapB[$x.claim] = $x }

    $rows = @()
    foreach ($k in $mapA.Keys) {
      if (-not $mapB.ContainsKey($k)) {
        $rows += [pscustomobject]@{ claim = $k; kind = 'removed'; a = $mapA[$k].verdict; b = '(无)'; note = '断言在 B 中消失' }
        continue
      }
      $va = $mapA[$k]; $vb = $mapB[$k]
      if ($va.verdict -ne $vb.verdict) {
        $kind = if ($va.verdict -eq 'pass' -and $vb.verdict -eq 'fail') { 'REGRESSION' } else { 'flip' }
        $rows += [pscustomobject]@{ claim = $k; kind = $kind; a = $va.verdict; b = $vb.verdict; note = "实测:$($va.observed) → $($vb.observed)" }
      }
      elseif ([string]$va.observed -ne [string]$vb.observed) {
        $rows += [pscustomobject]@{ claim = $k; kind = 'drift'; a = $va.verdict; b = $vb.verdict; note = "值变了:$($va.observed) → $($vb.observed)" }
      }
    }
    foreach ($k in $mapB.Keys) {
      if (-not $mapA.ContainsKey($k)) {
        $rows += [pscustomobject]@{ claim = $k; kind = 'added'; a = '(无)'; b = $mapB[$k].verdict; note = '断言在 B 中新增' }
      }
    }

    $regressions = @($rows | Where-Object { $_.kind -eq 'REGRESSION' })
    $verdictA = $A.verdict; $verdictB = $B.verdict

    Write-Host ("A: {0}  ({1} 条可比对内容, verdict={2})" -f (Split-Path $CaseFile -Leaf), $cmpA.Count, $verdictA)
    Write-Host ("B: {0}  ({1} 条可比对内容, verdict={2})" -f (Split-Path $Other -Leaf), $cmpB.Count, $verdictB)
    Write-Host ""
    if ($rows.Count -eq 0) {
      Write-Host "  无变化:全部断言的判定与实测值都一致"
    }
    else {
      $rows | Sort-Object kind, claim | Format-Table -AutoSize -Wrap @{n='判定';e={$_.kind}}, @{n='A';e={$_.a}}, @{n='B';e={$_.b}}, @{n='说明';e={$_.note}} | Out-String -Width 150 | Write-Host
    }

    $md = @()
    $md += "# evidence diff"
    $md += ""
    $md += "- A: ``$(Split-Path $CaseFile -Leaf)`` verdict=**$verdictA**"
    $md += "- B: ``$(Split-Path $Other -Leaf)`` verdict=**$verdictB**"
    $md += ""
    if ($rows.Count -eq 0) {
      $md += "无变化。"
    }
    else {
      $md += "| 断言 | 判定 | A | B | 说明 |"
      $md += "|---|---|---|---|---|"
      foreach ($r in ($rows | Sort-Object kind, claim)) {
        $md += ("| {0} | **{1}** | {2} | {3} | {4} |" -f $r.claim, $r.kind, $r.a, $r.b, ($r.note -replace '\|', '\|'))
      }
    }
    $path = Join-Path $OutDir ("diff-" + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + ".md")
    [IO.File]::WriteAllText($path, ($md -join "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ""
    Write-Host ("regressions: {0}" -f $regressions.Count)
    Write-Host ("报告       : {0}" -f $path)
    if ($regressions.Count -gt 0) { exit 1 }
    exit 0
  }
}
