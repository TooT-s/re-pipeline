# Build the Lean kernel that `bend --verdict` needs on Windows.
#
# WHY THIS EXISTS
#   Upstream Bend 2 releases carry prebuilt kernels for darwin/linux only. On
#   Windows `bend --verdict` fails three separate ways, all of them upstream
#   bugs in bendlang/bend's safe.ts (not in our wrapper):
#
#     1. bin/lean lookup: safe.ts probes `<toolchain>/bin/lean` (no .exe), so on
#        Windows the existence check always fails and it falls back to a bare
#        `lean` on PATH.
#     2. rename: after `leanc -o bendtt` it renames `<build>/bendtt` ->
#        `<cache>/bendtt`, but Windows leanc writes `bendtt.exe`. ENOENT.
#     3. (not a bug) the kernel itself is correct once built.
#
#   $BENDTT is the escape hatch upstream provides: point it at a built kernel
#   and safe.ts skips steps 1 and 2 entirely. So we build the kernel once here
#   and let .bend-bin/bend.cmd export $BENDTT.
#
# WHAT IT DOES
#   1. Locates lean + leanc (elan toolchain first, then PATH).
#   2. Compiles <bend2>/bendtt.lean -> bendtt.c -> bendtt.exe.
#   3. Smoke-tests the kernel on the two fixtures in scripts/bend-smoke/
#      (a true theorem must exit 0, a false one must exit 1) and REFUSES to
#      report success unless BOTH arms behave. A kernel that always says FAIL
#      is as useless as one that always says PASS, and without the two-arm
#      check we could not tell which we had.
#
# The output lands in %USERPROFILE%\.bend\kernel. Nothing here writes into the
# repo, so this script is safe to re-run and safe to delete.

$ErrorActionPreference = "Stop"
$env:PYTHONIOENCODING = "utf-8"

$kernelDir = Join-Path $env:USERPROFILE ".bend\kernel"
$bendSrc   = Join-Path $env:USERPROFILE ".bend-src\bend2"

# ── 1. locate the toolchain ──────────────────────────────────────────────
# elan keeps toolchains under ~/.elan/toolchains/<name>/bin. Search newest
# first so a v4.34.0 install wins over an older one if several exist.
$cands = @()
if (Test-Path (Join-Path $env:USERPROFILE ".elan\toolchains")) {
    $cands += Get-ChildItem (Join-Path $env:USERPROFILE ".elan\toolchains") -Directory |
              Sort-Object Name -Descending |
              ForEach-Object { Join-Path $_.FullName "bin" }
}
$cands += @($env:PATH -split ";" | Where-Object { $_ -and (Test-Path (Join-Path $_ "lean.exe")) })

$leanBin = $null
foreach ($c in $cands) {
    if ((Test-Path (Join-Path $c "lean.exe")) -and (Test-Path (Join-Path $c "leanc.exe"))) {
        $leanBin = $c
        break
    }
}
if (-not $leanBin) {
    Write-Host "未找到 lean.exe / leanc.exe。" -ForegroundColor Red
    Write-Host "安全检查：Get-Command lean" -ForegroundColor Yellow
    Write-Host "Lean v4.34.0: https://github.com/leanprover/lean4/releases/tag/v4.34.0" -ForegroundColor Yellow
    exit 2
}
Write-Host "toolchain: $leanBin"

# ── 2. compile ───────────────────────────────────────────────────────────
$src = Join-Path $bendSrc "bendtt.lean"
if (-not (Test-Path $src)) {
    Write-Host "缺 $src —— 先 clone bendlang/bend 到 $bendSrc" -ForegroundColor Red
    exit 2
}

New-Item -ItemType Directory -Force -Path $kernelDir | Out-Null
Copy-Item $src $kernelDir -Force
Push-Location $kernelDir
try {
    Write-Host "lean -c bendtt.c ..." -NoNewline
    & (Join-Path $leanBin "lean.exe") -c bendtt.c bendtt.lean
    if ($LASTEXITCODE -ne 0) { Write-Host " 失败" -ForegroundColor Red; exit 3 }
    Write-Host " ok"

    Write-Host "leanc -O3 ..." -NoNewline
    & (Join-Path $leanBin "leanc.exe") -O3 -DNDEBUG bendtt.c -o bendtt
    if ($LASTEXITCODE -ne 0) { Write-Host " 失败" -ForegroundColor Red; exit 3 }
    Write-Host " ok"
} finally {
    Pop-Location
}

$kernel = Join-Path $kernelDir "bendtt.exe"
if (-not (Test-Path $kernel)) { Write-Host "内核未生成：$kernel" -ForegroundColor Red; exit 3 }
$mb = [math]::Round((Get-Item $kernel).Length / 1MB, 2)
Write-Host "内核: $kernel  ($mb MB)"

# ── 3. two-arm smoke test ────────────────────────────────────────────────
# Both arms must behave. A kernel that only ever rejects is not a verifier.
$env:BENDTT = $kernel
$env:PATH = "$leanBin;$env:PATH"
$root = Split-Path $PSScriptRoot -Parent
$bend = Join-Path $root ".bend-bin\bend.cmd"
$smoke = Join-Path $root "scripts\bend-smoke"

$arms = @(
    @{ file = "add_comm.bend"; want = 0; desc = "真定理必须 accept" },
    @{ file = "impossible.bend"; want = 1; desc = "假命题必须 reject" }
)
$fail = 0
foreach ($a in $arms) {
    $p = Join-Path $smoke $a.file
    if (-not (Test-Path $p)) { Write-Host "缺探针 $p" -ForegroundColor Red; $fail++; continue }
    & $bend $p --verdict *> $null
    $rc = $LASTEXITCODE
    if ($rc -eq $a.want) {
        Write-Host ("  [{0}] {1} -> exit {2}" -f "PASS", $a.desc, $rc) -ForegroundColor Green
    } else {
        Write-Host ("  [{0}] {1} -> exit {2} (want {3})" -f "FAIL", $a.desc, $rc, $a.want) -ForegroundColor Red
        $fail++
    }
}

if ($fail -gt 0) {
    Write-Host "内核建成了但两臂对照没过 —— 不要用它当闸门。" -ForegroundColor Red
    exit 4
}
Write-Host "内核可用。.bend-bin\bend.cmd 会自动设置 BENDTT。" -ForegroundColor Green
exit 0
