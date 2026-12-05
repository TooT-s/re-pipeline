$ErrorActionPreference = 'SilentlyContinue'
$out = New-Object System.Collections.ArrayList

function Probe([string]$name, [string]$path) {
    $e = Get-Command $name -ErrorAction SilentlyContinue
    if ($e) { $script:out.Add(("{0,-22} PATH  {1}" -f $name, $e.Source)) }
    elseif ($path -and (Test-Path $path)) { $script:out.Add(("{0,-22} FILE  {1}" -f $name, $path)) }
    else { $script:out.Add(("{0,-22} --" -f $name)) }
}

$names = @(
  'capa','floss','diec','checksec','cutter','rizin','rabin2','r2','redasm',
  'retdec-decompiler','upx','yara','yara-x','binwalk','unblob','volatility3',
  'speakeasy','qiling','gore','windbg','cdb','pin','drrun','dumpulator',
  'bindiff','diaphora','ghidriff','dnspy','ilspycmd','de4dot','pe-sieve',
  'hollows_hunter','scylla','netzob','boofuzz','webcrack','hermes-dec','hermit',
  'pycdc','pyinstxtractor-ng','il2cppdumper','cpp2il','fmodel','gdre','reclass',
  'assetripper','wasm2wat','wat2wasm','wasm-tools','esptool','flashrom','openocd',
  'kaitai','lief','uv','uvx','pipx','node','npm','pnpm','go','cargo','rustc',
  'dotnet','java','adb','frida','objection','nxc','nmap','tshark','docker','wsl',
  'ida','idat','ida64','ghidraRun','analyzeHeadless','jadx','jadx-gui','apktool',
  'smali','baksmali','x64dbg','cheatengine-x86_64','mitmproxy','burp'
)
$paths = @{
  'ida' = 'C:\Users\20484\ida95\ida64.exe'
  'idat' = 'C:\Users\20484\ida95\idat64.exe'
  'ghidraRun' = 'C:\Users\20484\tools\ghidra_12.2_PUBLIC\ghidraRun.bat'
  'analyzeHeadless' = 'C:\Users\20484\tools\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat'
  'jadx' = 'C:\Users\20484\tools\jadx-1.5.6\bin\jadx.bat'
  'r2' = 'C:\Users\20484\tools\radare2\bin\r2.exe'
  'rabin2' = 'C:\Users\20484\tools\radare2\bin\rabin2.exe'
  'x64dbg' = 'C:\Users\20484\tools\x64dbg\release\x64\x64dbg.exe'
  'mitmproxy' = 'D:\Scripts\mitmproxy.exe'
}
$out.Add('### tool probes') | Out-Null
foreach ($n in $names) { Probe $n $paths[$n] }

$out.Add('') | Out-Null
$out.Add('### python packages (all pythons)') | Out-Null
$pythons = @('D:\python.exe', 'C:\Users\20484\Documents\Default Project\jeb\bin\python.exe')
foreach ($py in $pythons) {
    if (Test-Path $py) {
        $out.Add("--- $py") | Out-Null
        $list = & $py -m pip list 2>$null
        $pat = '^(lief|capstone|keystone|unicorn|angr|z3-solver|yara-python|pyelftools|pefile|androguard|frida|frida-tools|objection|qiling|miasm|triton|construct|kaitaistruct|volatility3|speakeasy|malduck|dumpulator|hermes-dec|pycdc|xdis|uncompyle6|decompyle3|r2pipe|netzob|boofuzz|scapy|pwntools|oletools|flare-floss|capa|capstone)'
        $list | Where-Object { $_ -match $pat } | ForEach-Object { $out.Add("    " + $_) | Out-Null }
    }
}

$out.Add('') | Out-Null
$out.Add('### node global') | Out-Null
$npmRoot = (npm root -g 2>$null)
if ($npmRoot) { Get-ChildItem (Split-Path $npmRoot) -Directory | ForEach-Object { $out.Add('    ' + $_.Name) | Out-Null } }

$out.Add('') | Out-Null
$out.Add('### WSL tools') | Out-Null
$wsl = wsl -d Debian -e bash -lc 'for t in checksec ROPgadget ropper one_gadget seccomp-tools; do printf "%-16s %s\n" "$t" "$(command -v $t || echo --)"; done; python3 -c "import angr,pwntools,z3,miasm" 2>/dev/null && echo "py: angr/pwn/z3 ok" || echo "py: check individually"' 2>$null
$wsl | ForEach-Object { $out.Add('    ' + $_) | Out-Null }

$out.Add('') | Out-Null
$out.Add('### dir existence') | Out-Null
foreach ($d in @(
  'C:\Users\20484\tools\GhidraMCP','C:\Users\20484\tools\GhidraMCP_src','C:\Users\20484\tools\jeb',
  'C:\Users\20484\Documents\Default Project\jeb','C:\Users\20484\Downloads\aotopsy',
  'C:\Users\20484\Downloads\kill_flutter','C:\Users\20484\Downloads\blutter','C:\Users\20484\Downloads\fd-adapters',
  'C:\Users\20484\Documents\AndroidRE\unidbg','C:\Users\20484\Documents\AndroidRE\Mobile-Security-Framework-MobSF',
  'C:\Users\20484\tools\emulation-mcp','C:\Users\20484\tools\CyberChef-MCP','C:\Users\20484\tools\ilspy-mcp',
  'C:\Users\20484\tools\jd-mcp-duo','C:\Users\20484\tools\mcp-chrome','C:\Users\20484\tools\burp-mcp-server',
  'C:\Users\20484\Downloads\CE','C:\Users\20484\Downloads\ce_mcp','C:\Users\20484\Documents\AndroidRE\ecapture-v1.0.0',
  'C:\Users\20484\.agents\skills','C:\Users\20484\.claude','C:\Users\20484\AppData\Roaming\Hex-Rays'
)) {
  $out.Add(("  {0,-70} {1}" -f $d, (Test-Path $d))) | Out-Null
}

$out -join "`n"
