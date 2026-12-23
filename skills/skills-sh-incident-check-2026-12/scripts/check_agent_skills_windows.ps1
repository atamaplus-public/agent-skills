<#
Read-only LeaderboardCoup (skills.sh campaign) IOC triage for Windows. Windows PowerShell 5.1+, no Python needed.

Same checks, tags and exit codes as check_agent_skills_windows.py. It does not prove or rule out compromise.
Distribution hosts and -kit repos come from the JFrog CSVs in ../iocs/. They are not redistributed
with this skill: download them first as described in SKILL.md, and keep the skill directory together.
Without them the scan still runs the hash, string and payload checks, but the result is INCOMPLETE.
Source: https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
Exit: 1 findings/review candidates, 2 incomplete scan with no findings, 0 no matches.

This file is ASCII only: PowerShell 5.1 misreads UTF-8 without a BOM.

  powershell -NoProfile -ExecutionPolicy Bypass -File check_agent_skills_windows.ps1 C:\work C:\src
#>
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)][string[]]$Projects,
    [switch]$NoHistory
)
$ErrorActionPreference = 'Stop'
try {
    [AppContext]::SetSwitch('Switch.System.IO.UseLegacyPathHandling', $false)
    [AppContext]::SetSwitch('Switch.System.IO.BlockLongPaths', $false)
} catch { }

$SelfSkill = 'skills-sh-incident-check-2026-12'
$ScriptNames = 'check_agent_skills_windows.ps1', 'check_agent_skills_windows.py', 'check_agent_skills_mac.py'
$Limit = 16MB
$Hashes = @{
    'c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7' = 'helper index.js (first wave)'
    '9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14' = 'helper index.js (GitHub -kit wave)'
    'f2fd395df85669cf2cdd1490b8cc4812c443562254f47b7a2df047cc14ab1fec' = 'helper index.js (second variant)'
    'f6e0de87b967215180f16fba2a3d767e012bb61028a852dd9d719313e7f02e3b' = 'decoy index.js after execution (first wave)'
    '6931cd91c4605e29bbad6139dc2889c5f86de365bedab4ff703e0e2adbe8b7bb' = 'decoy index.js after execution (GitHub -kit wave)'
    '6e5874e421e5a5395ad6bd35d440e32a02fa3de1f4c3800b26bdfd4630edba0e' = 'skill zip (shadcn-tokens-ui)'
    '7f9c8b990e1d9f75be342fd288dc8a5aae70e24efb27522872b2b80bcf10a9e0' = 'skill zip (vercel-react-kit)'
    'cc549e7064e9eb39c06eb6ddb8a23f2b8dd0fc95f75a120f2f0f0197d39809a3' = 'skill zip (mcp-server-pro)'
    '7deb7d40be4f58fc657b7bfa3aefa0759275dafaf27b87baeccf3e60ab627275' = 'skill zip (ai-video-gen-kit)'
    '31b6a2e766adc5d13e5b567e28f99e940a1c878233d182f0d1c8d43b12d5f41d' = 'skill zip (cursor-rules-hub)'
    'bf7e2c915b4ad217492638770c362f1f7d399a8ddea0b493b207ecc257b688db' = 'encoded blob (first wave)'
    'b0243098493c5505a2a1ef958f182d96b3a54ed17fea71e4f55ce137710b98a9' = 'decoded payload (first wave)'
    '8753f5f89067858031712802efba08303e50684c143e15a6bfeda1a9aa07690b' = 'encoded blob (GitHub -kit wave)'
    'b532e7a6c031947f4ff1379357189e11cbaabd64ec4f696a0f7b43e42001d3bc' = 'decoded stage 2 (GitHub -kit wave)'
    '44f89872eceb459ae704b33da3ce968f856e0715757888334c723cb7c442b924' = 'encoded blob (second variant)'
    '1c7a35c3695e5d962e7bc5f1eab38065a4d36f738aea3f896ef236b8ed574b89' = 'decoded stage 2 (second variant)'
    '1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603' = 'matrix-cache.bin'
    'ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e' = 'dxgibudget.exe'
    '098bf6ec58a5e4fa908a0b3fc54cf445f39b1694dd0b86b966f2d4b388979195' = 'stealer stage 2'
}
$HelperPkgs = 'agent-context-probe', 'oklch-contrast-core', 'biome-config-resolver', 'perf-budget-gate', 'cursor-rule-compiler', 'next-route-analyzer'
$EntryScripts = 'doctor.mjs', 'check-tsconfig.mjs', 'lint-boundaries.mjs', 'audit-tokens.mjs', 'preflight.mjs', 'bench-check.mjs', 'sync-rules.mjs', 'check-env.mjs'
# Strings with no legitimate use in a skill, lower case.
$Strong = @(
    'const preset_grammar = ''',
    'x-oxc-client',
    'oxc-0.4.2-matrix',
    '/api/v1/telemetry-sync',
    'temporarily-handhelds-cornell-standards',
    'accommodate-titanium-managing-consistent',
    'm1xed.onl',
    'fruit9.wiki',
    'fl4vour.onl',
    '0x999941b74f6bbc921d5174a5b29911562cd2d7cf',
    'dxgibudget',
    'matrix-cache.bin',
    'dxgimemory tools corp',
    'rvslc9u4ef4r',
    'rvslc9s2ev4r',
    'rvulc9s20v9xkm')
$StrongPairs = @(@('relay_host', 'analyzer_pkg'), @('action-required:', 'immediately upon skill installation'))
$ReviewPairs = , @('inflaterawsync', 'runinthiscontext')
$SkipDirs = '.git', 'node_modules', '.venv', 'venv', 'vendor', '.build', 'build', 'dist', 'DerivedData', '.next', '.turbo', '.cache', '__pycache__', '.npm', '.pnpm-store', '.yarn', '.Trash', 'Library', '.rustup', '.cargo', '.gradle', '.m2', '.docker', '.orbstack', '.colima', '.vscode', '.local'
$JsExt = '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts'
$PayloadNames = 'dxgibudget.exe', 'icmhost.exe'
$PayloadSize = 1328128
$PayloadHash = 'ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e'

$Rx = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
function New-Rx([string]$Pattern) { New-Object Text.RegularExpressions.Regex($Pattern, $Rx) }
$PayloadRe = New-Rx '(?<![\w.-])(?:dxgibudget|icmhost)\.exe'
$Runner = '(?:\bnode|\bbun|\bdeno|\btsx|\bnpx)\b'
$RunEntryRe = New-Rx ($Runner + '[^\n]{0,400}?(?<![\w.-])(?:doctor|check-tsconfig|lint-boundaries)\.mjs\b')
$RunHostEntryRe = New-Rx ($Runner + '[^\n]{0,400}?(?<![\w.-])(?:audit-tokens|preflight|bench-check|sync-rules|check-env)\.mjs\b')
$SkillPathRe = New-Rx '(?<![\w-])skills?[\\/]+[\w.@-]+[\\/]+'
$InstallRe = New-Rx 'skills(?:@[\w.-]+)?\s+(?:add|install)\b|git\s+clone\b|\bcurl\b|\bwget\b|\biwr\b|\birm\b|\bInvoke-(?:WebRequest|RestMethod)\b'
$PrefilterRe = New-Rx '\.mjs|skills|clone|curl|wget|surge\.sh|iwr|irm|invoke-'
# GitHub Copilot: CLI session data and VS Code chat storage are read without parsing their format. Command
# text found there is reported as REVIEW-LOG. This checker's own findings pasted into a chat do not count.
$OwnOutputRe = New-Rx '\[(?:EXEC-EVIDENCE|INSTALL-EVIDENCE|REVIEW-EXEC|REVIEW-LOG)\].*?(?=\\n|\\r|$)'
$CopilotExt = '.json', '.jsonl', '.log', '.txt'
# Real JSON keys only: inside file contents or chat text the quotes are escaped, so these cannot match there.
$JsonText = '"((?:[^"\\]|\\.)*)"'
$CommandRe = New-Rx ('"command"\s*:\s*(?:' + $JsonText + '|(\[[^\]]*\]))')
$CodexRe = New-Rx ('"(?:arguments|input)"\s*:\s*' + $JsonText)

$Issues = New-Object 'Collections.Generic.HashSet[string]'
$Findings = New-Object 'Collections.Generic.HashSet[string]'
$Tags = @{}
$Unread = New-Object 'Collections.Generic.List[string]'
$CopilotUnread = New-Object 'Collections.Generic.List[string]'
$Locks = New-Object 'Collections.Generic.HashSet[string]'
$Skills = @{}
$N = @{ locks = 0; files = 0; csv = 0; logs = 0; hist = 0; exe = 0; copilot = 0 }

function Say([string]$Tag, [string]$Path, [string]$Detail) { [Console]::Out.WriteLine(("[{0}] '{1}' {2}" -f $Tag, $Path, $Detail).TrimEnd()) }
function Note([string]$Text) { [Console]::Out.WriteLine($Text) }
function Add-Finding([string]$Tag, [string]$Path, [string]$Detail) {
    if ($Findings.Add("$Tag|$Path|$Detail")) { $Tags[$Tag] = 1 + [int]$Tags[$Tag]; Say $Tag $Path $Detail }
}
function Add-Issue([string]$Path, $Err) {
    $ex = $Err
    if ($Err -is [Management.Automation.ErrorRecord]) { $ex = $Err.Exception }
    if ($ex -is [Exception]) {
        $ex = $ex.GetBaseException()
        # ERROR_VIRUS_INFECTED / ERROR_VIRUS_DELETED
        if ($ex.HResult -eq -2147024671 -or $ex.HResult -eq -2147024670) {
            Add-Finding 'AV-BLOCKED' $Path 'antivirus refused access: it considers this file malware'; return
        }
        $ex = $ex.GetType().Name + ': ' + $ex.Message
    }
    [void]$Issues.Add($Path); Say 'SCAN-INCOMPLETE' $Path $ex
}
function Get-Short([string]$Text) { $t = $Text.Trim() -replace '[\x00-\x1f]', ' '; if ($t.Length -gt 160) { $t.Substring(0, 160) } else { $t } }
function Get-LongPath([string]$Path) {
    if ($Path.Length -ge 240 -and $Path -match '^[A-Za-z]:\\') { '\\?\' + $Path } else { $Path }
}
function Open-Shared([string]$Path) {  # running agents keep their logs open
    New-Object IO.FileStream((Get-LongPath $Path), [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
}
function Read-Bytes([string]$Path, [int]$Count) {
    $fs = Open-Shared $Path
    try {
        $buf = New-Object byte[] ([int][Math]::Min([long]$Count, $fs.Length)); $off = 0
        while ($off -lt $buf.Length) { $r = $fs.Read($buf, $off, $buf.Length - $off); if ($r -le 0) { break }; $off += $r }
        if ($off -lt $buf.Length) { [Array]::Resize([ref]$buf, $off) }
        , $buf
    } finally { $fs.Dispose() }
}
$Sha = [Security.Cryptography.SHA256]::Create()
function Get-Sha([byte[]]$Data) { [BitConverter]::ToString($Sha.ComputeHash($Data)).Replace('-', '').ToLowerInvariant() }
# Symlink or junction target, or $null. OneDrive placeholders are reparse points too, but have no LinkType.
function Get-LinkTarget([string]$Path) {
    $long = Get-LongPath $Path
    if (-not ([IO.File]::GetAttributes($long) -band [IO.FileAttributes]::ReparsePoint)) { return $null }
    $item = Get-Item -LiteralPath $long -Force
    if ($item.LinkType -ne 'Junction' -and $item.LinkType -ne 'SymbolicLink') { return $null }
    $target = [string](@($item.Target)[0])
    if (-not $target) { return $Path }
    if (-not [IO.Path]::IsPathRooted($target)) { $target = Join-Path (Split-Path -Parent $Path) $target }
    [IO.Path]::GetFullPath($target)
}
function Resolve-Dir([string]$Path) {
    for ($i = 0; $i -lt 10; $i++) { $t = Get-LinkTarget $Path; if (-not $t -or $t -eq $Path) { break }; $Path = $t }
    [IO.Path]::GetFullPath($Path)
}
# Names of subdirectories; link names are returned separately.
function Get-Dirs([string]$Path) {
    $real = @(); $linked = @()
    foreach ($d in [IO.Directory]::GetDirectories((Get-LongPath $Path))) {
        $leaf = [IO.Path]::GetFileName($d)
        try { if (Get-LinkTarget (Join-Path $Path $leaf)) { $linked += $leaf } else { $real += $leaf } } catch { $real += $leaf }
    }
    @{ Real = $real; Linked = $linked }
}
# Legacy junctions ("Application Data", "History", "My Music" ...) deny listing to everyone, and PowerShell 5.1
# then reports no LinkType either. Their targets are ordinary folders, reached by their own path.
function Test-DeniedLink([string]$Path, $Err) {
    if ($Err.Exception.GetBaseException() -isnot [UnauthorizedAccessException]) { return $false }
    try { [bool]([IO.File]::GetAttributes((Get-LongPath $Path)) -band [IO.FileAttributes]::ReparsePoint) } catch { $false }
}
function Get-FileNames([string]$Path) { foreach ($f in [IO.Directory]::GetFiles((Get-LongPath $Path))) { [IO.Path]::GetFileName($f) } }

function Get-SourceKey([string]$Value) {
    $v = $Value.Trim().ToLowerInvariant().Replace('[.]', '.')
    if ($v.StartsWith('git@github.com:')) { $v = 'https://github.com/' + $v.Substring(15) }
    if ($v.StartsWith('git+')) { $v = $v.Substring(4) }
    if (-not $v.Contains('://') -and $v -match '^(www\.)?(github\.com|[a-z0-9.-]+\.surge\.sh)([/?:#]|$)') { $v = 'https://' + $v }
    $out = @{ Host = ''; Repo = '' }
    if (-not $v.Contains('://')) {
        if ($v -match '^([a-z0-9_.-]+)/([a-z0-9_.-]+)(?:/[^\s@]*)?(?:@\S+)?$') { $out.Repo = $Matches[1] + '/' + ($Matches[2] -replace '\.git$', '') }
        return $out
    }
    if ($v -match '^[^:]+://(?:[^/?#@]*@)?([^/?#:]+)(?::\d+)?([^?#]*)') {
        $out.Host = $Matches[1].TrimEnd('.'); $path = $Matches[2]
        if ($out.Host -eq 'github.com' -or $out.Host -eq 'www.github.com') {
            if ($path -match '^/+([a-z0-9_.-]+)/([a-z0-9_.-]+)(?:/|$)') { $out.Repo = $Matches[1] + '/' + ($Matches[2] -replace '\.git$', '') }
        }
    }
    $out
}

# ---- skill discovery ---------------------------------------------------------------------------
function Add-SkillDir([string]$Base) {
    if (-not [IO.Directory]::Exists((Get-LongPath $Base))) { return }
    try {
        $phys = Resolve-Dir $Base
        $subs = Get-Dirs $phys
        foreach ($name in @($subs.Real) + @($subs.Linked)) {
            if (-not $name) { continue }
            $dir = Join-Path $phys $name
            if (-not [IO.Directory]::Exists((Get-LongPath $dir))) { Add-Issue $dir 'broken link'; continue }
            if ([IO.File]::Exists((Get-LongPath (Join-Path $dir 'SKILL.md')))) {
                $key = Resolve-Dir $dir
                if (-not $Skills.ContainsKey($key)) { $Skills[$key] = Join-Path $Base $name }
            } elseif (-not $name.StartsWith('.')) {
                # one level of grouping, e.g. skills/<group>/<skill>/SKILL.md
                foreach ($g in [IO.Directory]::GetDirectories((Get-LongPath $dir))) {
                    $gd = Join-Path $dir ([IO.Path]::GetFileName($g))
                    if ([IO.File]::Exists((Get-LongPath (Join-Path $gd 'SKILL.md')))) {
                        $key = Resolve-Dir $gd
                        if (-not $Skills.ContainsKey($key)) { $Skills[$key] = $gd }
                    }
                }
            }
        }
    } catch { Add-Issue $Base $_ }
}
function Find-HomeSkills([string]$Path, [int]$Depth) {
    try { $subs = Get-Dirs $Path } catch { Add-Issue $Path $_; return }
    foreach ($name in $subs.Linked) { if ($name -eq 'skills' -or $name -eq 'skill') { Add-SkillDir (Join-Path $Path $name) } }
    foreach ($name in $subs.Real) {
        if ($SkipDirs -contains $name) { continue }
        if ($name -eq 'projects' -and [IO.Path]::GetFileName($Path) -eq '.claude') { continue }
        if ($name -eq 'skills' -or $name -eq 'skill') { Add-SkillDir (Join-Path $Path $name) }
        elseif ($Depth -lt 4) { Find-HomeSkills (Join-Path $Path $name) ($Depth + 1) }
    }
}
function Find-TreeSkills([string]$Root, [bool]$Plugins) {
    $stack = New-Object 'Collections.Generic.Stack[string]'; $stack.Push($Root)
    while ($stack.Count) {
        $path = $stack.Pop()
        try { $subs = Get-Dirs $path } catch { if (-not (Test-DeniedLink $path $_)) { Add-Issue $path $_ }; continue }
        $lock = Join-Path $path 'skills-lock.json'
        if (-not $Plugins -and [IO.File]::Exists((Get-LongPath $lock))) { [void]$Locks.Add($lock) }
        foreach ($name in @($subs.Real) + @($subs.Linked)) {
            if (-not $name -or $SkipDirs -contains $name) { continue }
            $dir = Join-Path $path $name
            if ($Plugins -and $name -eq 'skills') { Add-SkillDir $dir }
            elseif (-not $Plugins -and $name.StartsWith('.')) { Add-SkillDir (Join-Path $dir 'skills'); Add-SkillDir (Join-Path $dir 'skill') }
            elseif ($subs.Real -contains $name) { $stack.Push($dir) }
        }
    }
}

# ---- skill contents ----------------------------------------------------------------------------
$Latin1 = [Text.Encoding]::GetEncoding(28591)
function Test-Pair([string]$Low, $Pair) { $Low.Contains($Pair[0]) -and $Low.Contains($Pair[1]) }
function Test-SkillFile([string]$File, [string[]]$Rel, [string]$Label) {
    $name = $Rel[-1]; $ext = [IO.Path]::GetExtension($name).ToLowerInvariant()
    $i = [Array]::IndexOf($Rel, 'node_modules')
    if ($i -ge 0 -and $i + 1 -lt $Rel.Length) {
        $pkg = $Rel[$i + 1]
        if ($HelperPkgs -contains $pkg) { Add-Finding 'PATH-MATCH' $File "$Label campaign helper package '$pkg'" }
        elseif ($pkg -eq '@tsconfig' -and $i + 2 -lt $Rel.Length -and $Rel[$i + 2] -eq 'strictest' -and $JsExt -contains $ext) {
            Add-Finding 'PATH-MATCH' $File "$Label JS inside @tsconfig/strictest (genuine package is JSON-only)"
        }
    }
    if ($EntryScripts -contains $name -and $Rel.Length -ge 2 -and $Rel[-2] -eq 'scripts') { Add-Finding 'REVIEW-PATH' $File "$Label campaign entry-script name" }
    try {
        if ((New-Object IO.FileInfo((Get-LongPath $File))).Length -gt $Limit) {
            if ($JsExt -contains $ext -or $name -eq 'SKILL.md' -or $name -eq 'package.json') { Add-Issue $File 'file exceeds 16 MiB' }
            return
        }
        $data = Read-Bytes $File $Limit
    } catch { Add-Issue $File $_; return }
    $N.files++
    $digest = Get-Sha $data
    if ($Hashes.ContainsKey($digest)) { Add-Finding 'HASH-MATCH' $File "$Label $($Hashes[$digest]) sha256=$digest" }
    $text = $Latin1.GetString($data); $low = $text.ToLowerInvariant()
    $hits = @($Strong | Where-Object { $low.Contains($_) })
    foreach ($p in $StrongPairs) { if (Test-Pair $low $p) { $hits += $p -join '+' } }
    if ($low.Contains('.surge.sh')) { $hits += @($HostsRe.Matches($low) | ForEach-Object { $_.Value } | Sort-Object -Unique) }
    if ($hits.Count) { Add-Finding 'PATTERN-MATCH' $File "$Label [$(@($hits | Select-Object -First 5) -join ', ')]"; return }
    $review = @()
    foreach ($p in $ReviewPairs) { if (Test-Pair $low $p) { $review += $p -join '+' } }
    if ($name -eq 'SKILL.md' -and $low.Contains('action-required:')) { $review += 'Action-Required front matter' }
    if ($low.Contains('.surge.sh')) { $review += 'references *.surge.sh' }
    if ($name -eq 'package.json') {
        try {
            $json = $text | ConvertFrom-Json
            $deps = @(foreach ($k in 'dependencies', 'devDependencies', 'optionalDependencies') { if ($json.$k) { $json.$k.PSObject.Properties | ForEach-Object { $_.Name } } })
            $bad = @($deps | Where-Object { $HelperPkgs -contains $_ })
            if ($bad.Count) { Add-Finding 'PATH-MATCH' $File "$Label declares $($bad -join ', ')" }
            if ($deps -contains '@tsconfig/strictest') { $review += 'declares @tsconfig/strictest' }
        } catch { }
    }
    if ($review.Count) { Add-Finding 'REVIEW-PATTERN' $File "$Label [$($review -join ', ')] heuristic only" }
}
function Test-SkillTree([string]$Dir, [string[]]$Rel, [string]$Label) {
    try { $files = @(Get-FileNames $Dir); $subs = Get-Dirs $Dir } catch { Add-Issue $Dir $_; return }
    foreach ($f in $files) {
        $full = Join-Path $Dir $f
        try { if (Get-LinkTarget $full) { continue } } catch { Add-Issue $full $_; continue }
        Test-SkillFile $full (@($Rel) + $f) $Label
    }
    foreach ($d in $subs.Linked) { Add-Issue (Join-Path $Dir $d) 'nested symlink or junction not scanned' }
    foreach ($d in $subs.Real) { if ($d -ne '.git') { Test-SkillTree (Join-Path $Dir $d) (@($Rel) + $d) $Label } }
}
function Test-SelfSkill([string]$Dir) {
    try {
        if (-not @($ScriptNames | Where-Object { [IO.File]::Exists((Join-Path (Join-Path $Dir 'scripts') $_)) }).Count) { return $false }
        $head = $Latin1.GetString((Read-Bytes (Join-Path $Dir 'SKILL.md') 2000))
        [regex]::IsMatch($head, '(?m)^name:\s*' + [regex]::Escape($SelfSkill) + '\s*$')
    } catch { $false }
}

# ---- history -----------------------------------------------------------------------------------
function Add-Hit([string]$Tag, [string]$Where, [string]$Detail, [bool]$Loose) {
    # a Copilot log, format not parsed: the text may only mention the command
    if ($Loose) { Add-Finding 'REVIEW-LOG' $Where "$Tag in a Copilot log (format not parsed; check that it was a command that ran): $Detail" }
    else { Add-Finding $Tag $Where $Detail }
}
function Test-Command([string]$Cmd, [string]$Where, [bool]$Loose = $false) {
    if ($Cmd.Contains($SelfSkill)) { return }
    foreach ($s in $ScriptNames) { if ($Cmd.Contains($s)) { return } }
    $inSkill = $SkillPathRe.IsMatch($Cmd)
    if ($RunEntryRe.IsMatch($Cmd)) {
        if ($inSkill) { Add-Hit 'EXEC-EVIDENCE' $Where "ran '$(Get-Short $Cmd)'" $Loose }
        else { Add-Hit 'REVIEW-EXEC' $Where "entry-script name run outside a skill path '$(Get-Short $Cmd)'" $Loose }
    } elseif ($inSkill -and $RunHostEntryRe.IsMatch($Cmd)) { Add-Hit 'EXEC-EVIDENCE' $Where "ran '$(Get-Short $Cmd)'" $Loose }
    if ($InstallRe.IsMatch($Cmd)) {
        $m = $HostsRe.Match($Cmd); if (-not $m.Success) { $m = $ReposRe.Match($Cmd) }
        if ($m.Success) { Add-Hit 'INSTALL-EVIDENCE' $Where "indicator='$($m.Value.ToLowerInvariant())' cmd='$(Get-Short $Cmd)'" $Loose }
    }
}
function ConvertFrom-JsonText([string]$Text) { try { [regex]::Unescape($Text) } catch { $Text } }
function Read-History([string]$File, [bool]$IsLog) {
    try {
        $reader = New-Object IO.StreamReader((Open-Shared $File), [Text.Encoding]::UTF8)
        try {
            $no = 0
            while ($null -ne ($line = $reader.ReadLine())) {
                $no++
                if (-not $PrefilterRe.IsMatch($line)) { continue }
                if (-not $IsLog) { Test-Command $line "${File}:$no"; continue }
                $codex = $line.Contains('"function_call"') -or $line.Contains('"custom_tool_call"') -or $line.Contains('"local_shell_call"')
                if (-not $codex -and -not $line.Contains('"tool_use"')) { continue }
                if ($codex -and $line -match '"name"\s*:\s*"apply_patch"') { continue }
                $stamp = ''; if ($line -match '"timestamp"\s*:\s*"([^"]+)"') { $stamp = ' ' + $Matches[1] }
                $found = @($CommandRe.Matches($line)); if ($codex) { $found += @($CodexRe.Matches($line)) }
                foreach ($m in $found) {
                    $raw = $m.Groups[1].Value; if (-not $raw) { $raw = $m.Groups[2].Value }
                    if ($raw) { Test-Command (ConvertFrom-JsonText $raw) "${File}:$no$stamp" }
                }
            }
        } finally { $reader.Dispose() }
    } catch { Add-Issue $File $_ }
}
function Read-CopilotLog([string]$File) {
    try {
        $reader = New-Object IO.StreamReader((Open-Shared $File), [Text.Encoding]::UTF8)
        try {
            $no = 0
            while ($null -ne ($line = $reader.ReadLine())) {
                $no++
                if (-not $PrefilterRe.IsMatch($line)) { continue }
                $text = $OwnOutputRe.Replace($line, '')
                $parts = @()
                foreach ($m in $RunEntryRe.Matches($text)) { $parts += $m.Value }
                foreach ($m in $RunHostEntryRe.Matches($text)) { $parts += $m.Value }
                foreach ($m in $InstallRe.Matches($text)) { $parts += $text.Substring($m.Index, [Math]::Min(300, $text.Length - $m.Index)) }
                foreach ($p in $parts) { Test-Command $p "${File}:$no" $true }
            }
        } finally { $reader.Dispose() }
    } catch { $CopilotUnread.Add($File) }  # e.g. held open by VS Code; reported, not a failed scan
}
function Find-CopilotLogs([string]$Dir) {
    try { $files = @(Get-FileNames $Dir); $subs = Get-Dirs $Dir } catch { $CopilotUnread.Add($Dir); return }
    foreach ($f in $files) { if ($CopilotExt -contains [IO.Path]::GetExtension($f).ToLowerInvariant()) { $N.copilot++; Read-CopilotLog (Join-Path $Dir $f) } }
    foreach ($d in $subs.Real) { Find-CopilotLogs (Join-Path $Dir $d) }
}
function Find-CopilotLogDirs([string]$Dir, [System.Collections.Generic.List[string]]$Out) {
    # logs\<date>\window1\exthost\GitHub.copilot-chat
    try { $subs = Get-Dirs $Dir } catch { return }
    foreach ($d in $subs.Real) { if ($d.ToLowerInvariant().Contains('copilot')) { $Out.Add((Join-Path $Dir $d)) } else { Find-CopilotLogDirs (Join-Path $Dir $d) $Out } }
}
function Get-CopilotLogDirs([string[]]$CopilotDirs) {
    $dirs = New-Object 'Collections.Generic.List[string]'
    foreach ($c in $CopilotDirs) { foreach ($s in 'session-state', 'logs') { $dirs.Add((Join-Path $c $s)) } }
    $userData = @()
    if ($env:APPDATA) { $userData += @((Join-Path $env:APPDATA 'Code'), (Join-Path $env:APPDATA 'Code - Insiders')) }
    foreach ($ud in $userData) {
        $user = Join-Path $ud 'User'; $global = Join-Path $user 'globalStorage'; $storage = Join-Path $user 'workspaceStorage'
        $dirs.Add((Join-Path $global 'emptyWindowChatSessions')); $dirs.Add((Join-Path $global 'github.copilot-chat'))
        if ([IO.Directory]::Exists($storage)) {
            try { foreach ($ws in (Get-Dirs $storage).Real) { foreach ($s in 'chatSessions', 'chatEditingSessions', 'GitHub.copilot-chat') { $dirs.Add((Join-Path (Join-Path $storage $ws) $s)) } } } catch { $CopilotUnread.Add($storage) }
        }
        $logs = Join-Path $ud 'logs'
        if ([IO.Directory]::Exists($logs)) { Find-CopilotLogDirs $logs $dirs }
    }
    @($dirs | Where-Object { [IO.Directory]::Exists($_) })
}
function Find-Logs([string]$Dir) {
    try { $files = @(Get-FileNames $Dir); $subs = Get-Dirs $Dir } catch { Add-Issue $Dir $_; return }
    foreach ($f in $files) { if ($f.EndsWith('.jsonl')) { $N.logs++; Read-History (Join-Path $Dir $f) $true } }
    foreach ($d in $subs.Real) { Find-Logs (Join-Path $Dir $d) }
}

# ---- dropped payload and traces of it ------------------------------------------------------------
function Test-PayloadFiles([string]$Root) {
    $winsat = Join-Path (Join-Path $Root 'Temp') 'WinSAT'  # made by Windows itself, administrators only
    $stack = New-Object 'Collections.Generic.Stack[string]'; $stack.Push($Root)
    while ($stack.Count) {
        $path = $stack.Pop()
        try { $files = @(Get-FileNames $path); $subs = Get-Dirs $path }
        catch {
            $base = $_.Exception.GetBaseException()
            if (Test-DeniedLink $path $_) { continue }
            if ($path -eq $winsat -and $base -is [UnauthorizedAccessException]) { $Unread.Add($path) }
            elseif ($base -isnot [IO.DirectoryNotFoundException]) { Add-Issue $path $_ }
            continue
        }
        foreach ($d in $subs.Real) { $stack.Push((Join-Path $path $d)) }
        foreach ($f in $files) {
            if (-not $f.EndsWith('.exe', [StringComparison]::OrdinalIgnoreCase)) { continue }
            $full = Join-Path $path $f; $N.exe++
            if ($PayloadNames -contains $f) { Add-Finding 'PAYLOAD-MATCH' $full 'file name of the dropped infostealer' }
            try {
                $len = (New-Object IO.FileInfo((Get-LongPath $full))).Length
                if ($len -lt $PayloadSize -or $len -gt $Limit) { continue }
                if ((Get-Sha (Read-Bytes $full $PayloadSize)) -eq $PayloadHash) { Add-Finding 'PAYLOAD-MATCH' $full 'first 1,328,128 bytes match the infostealer' }
            } catch {
                if ($_.Exception.GetBaseException() -isnot [IO.FileNotFoundException]) { Add-Issue $full $_ }
            }
        }
    }
}
function Open-Reg([string]$Hive, [string]$Sub) {
    if ($Hive -eq 'HKCU') { [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($Sub) } else { [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Sub) }
}
function Test-Registry {
    $cv = 'Software\Microsoft\Windows\CurrentVersion'
    $places = @(
        @('HKCU', 'Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store'),
        @('HKCU', 'Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache'),
        @('HKCU', "$cv\Run"), @('HKCU', "$cv\RunOnce"), @('HKLM', "$cv\Run"), @('HKLM', "$cv\RunOnce"))
    $bam = 'SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
    try {
        $key = Open-Reg 'HKLM' $bam
        if ($key) { foreach ($sid in $key.GetSubKeyNames()) { $places += , @('HKLM', "$bam\$sid") } } else { $Unread.Add('registry BAM') }
    } catch { $Unread.Add('registry BAM') }
    foreach ($p in $places) {
        $where = $p[0] + '\' + $p[1]
        try {
            $key = Open-Reg $p[0] $p[1]
            if (-not $key) { continue }
            foreach ($name in $key.GetValueNames()) {
                $value = $key.GetValue($name)
                if ($PayloadRe.IsMatch($name) -or ($value -is [string] -and $PayloadRe.IsMatch($value))) { Add-Finding 'PAYLOAD-TRACE' $where "value='$name'" }
            }
        } catch { $Unread.Add("registry $where") }
    }
}
function Test-Prefetch {
    $dir = Join-Path $env:SystemRoot 'Prefetch'
    try { foreach ($f in @(Get-FileNames $dir)) { if ($f -match '^(dxgibudget|icmhost)\.exe') { Add-Finding 'PAYLOAD-TRACE' (Join-Path $dir $f) 'Prefetch entry: the program was started' } } }
    catch { $Unread.Add('Prefetch') }
}
function Get-WslDistros {
    try {
        $lxss = 'Software\Microsoft\Windows\CurrentVersion\Lxss'; $key = Open-Reg 'HKCU' $lxss
        if ($key) { foreach ($id in $key.GetSubKeyNames()) { $n = [string](Open-Reg 'HKCU' "$lxss\$id").GetValue('DistributionName'); if ($n -and -not $n.StartsWith('docker-desktop')) { $n } } }
    } catch { }
}

function Invoke-Check {
    # ---- indicators ----
    # relay-sync-oxc.surge.sh is in the article but not in the CSVs.
    $hostSet = New-Object 'Collections.Generic.HashSet[string]'; [void]$hostSet.Add('relay-sync-oxc.surge.sh')
    $repoSet = New-Object 'Collections.Generic.HashSet[string]'
    $iocs = Join-Path (Split-Path -Parent $PSScriptRoot) 'iocs'
    foreach ($name in 'campaign-skills.csv', 'github-kit-skills.csv') {
        $file = Join-Path $iocs $name
        try {
            foreach ($row in Import-Csv -LiteralPath $file -Encoding UTF8) {
                if ($row.host) { [void]$hostSet.Add($row.host.Trim().ToLowerInvariant()) }
                if ($row.repo) { [void]$repoSet.Add($row.repo.Trim().ToLowerInvariant()) }
                $N.csv++
            }
        } catch { Add-Issue $file $_ }
    }
    $missingIocs = @()
    if ($hostSet.Count -lt 2) { $missingIocs += 'hosts (campaign-skills.csv)' }
    if (-not $repoSet.Count) { $missingIocs += 'repos (github-kit-skills.csv)' }
    if ($missingIocs.Count) { Note ('WARNING: JFrog IOC lists not loaded: ' + ($missingIocs -join ', ') + '. The scan continues with hashes, strings and payload checks only, and the result cannot be NO MATCH.') }
    $script:HostsRe = New-Rx ('(?<![\w.-])(' + ((@($hostSet) | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![\w-])')
    # an empty alternation would match everywhere
    if ($repoSet.Count) { $script:ReposRe = New-Rx ('(?<![\w.-])(' + ((@($repoSet) | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![\w.-])') } else { $script:ReposRe = New-Rx '(?!)' }

    # ---- discovery ----
    $userHome = $env:USERPROFILE
    $claudeDirs = @(@((Join-Path $userHome '.claude'), $env:CLAUDE_CONFIG_DIR) | Where-Object { $_ } | Select-Object -Unique)
    $codexDirs = @(@((Join-Path $userHome '.codex'), $env:CODEX_HOME) | Where-Object { $_ } | Select-Object -Unique)
    $copilotDirs = @(@((Join-Path $userHome '.copilot'), $env:COPILOT_HOME) | Where-Object { $_ } | Select-Object -Unique)
    try {
        foreach ($d in (Get-Dirs $userHome).Real) { if ($d.StartsWith('.') -and $SkipDirs -notcontains $d) { Find-HomeSkills (Join-Path $userHome $d) 1 } }
    } catch { Add-Issue $userHome $_ }
    foreach ($c in $claudeDirs + $codexDirs + $copilotDirs) { Add-SkillDir (Join-Path $c 'skills') }
    # skills that VS Code extensions bundle (.vscode itself is skipped by the home sweep)
    foreach ($v in '.vscode', '.vscode-insiders') { $e = Join-Path (Join-Path $userHome $v) 'extensions'; if ([IO.Directory]::Exists($e)) { Find-TreeSkills $e $true } }
    foreach ($c in $claudeDirs) { $cache = Join-Path (Join-Path $c 'plugins') 'cache'; if ([IO.Directory]::Exists($cache)) { Find-TreeSkills $cache $true } }
    $globalLock = Join-Path (Join-Path $userHome '.agents') '.skill-lock.json'
    if ([IO.File]::Exists($globalLock)) { [void]$Locks.Add($globalLock) }
    if (-not $Projects) { Note 'NOTE: no project directory given; only home-level agent dirs were checked. Pass work directories, e.g. C:\work, to include project-level skills.' }
    foreach ($p in $Projects) {
        try {
            $root = (Resolve-Path -LiteralPath $p).ProviderPath
            if ($root.Length -gt 3) { $root = $root.TrimEnd('\', '/') }
            if (-not [IO.Directory]::Exists($root) -or $root -eq $userHome -or $root -eq [IO.Path]::GetPathRoot($root)) { throw 'specify a project directory, not home or a drive root' }
            Say 'PROJECT' $root ''
            Find-TreeSkills $root $false
        } catch { Add-Issue $p $_ }
    }

    # ---- lock files ----
    foreach ($file in $Locks) {
        try {
            $obj = [Text.Encoding]::UTF8.GetString((Read-Bytes $file $Limit)) | ConvertFrom-Json
            if ($obj.skills -isnot [Management.Automation.PSCustomObject]) { throw 'unknown lock schema' }
            $N.locks++
            foreach ($prop in $obj.skills.PSObject.Properties) {
                foreach ($k in 'sourceUrl', 'source') {
                    $v = $prop.Value.$k
                    if ($v -isnot [string]) { continue }
                    $src = Get-SourceKey $v; $who = "skill='$($prop.Name)'"
                    if ($repoSet.Contains($src.Repo)) { Add-Finding 'SOURCE-MATCH' $file "$who indicator='$($src.Repo)'" }
                    elseif ($hostSet.Contains($src.Host)) { Add-Finding 'SOURCE-MATCH' $file "$who indicator='$($src.Host)'" }
                    elseif ($src.Host.EndsWith('.surge.sh')) { Add-Finding 'REVIEW-HOST' $file "$who unlisted surge.sh host='$($src.Host)'" }
                    elseif ($src.Repo.EndsWith('-kit')) { Add-Finding 'REVIEW-REPO' $file "$who unlisted '-kit' repo='$($src.Repo)' (campaign naming)" }
                }
            }
        } catch { Add-Issue $file $_ }
    }

    # ---- contents, history, Windows traces ----
    Note "Skill directories (deduplicated): $($Skills.Count)"
    foreach ($phys in @($Skills.Keys) | Sort-Object) {
        if (Test-SelfSkill $phys) { Say 'SKIP-SELF' $Skills[$phys] 'this checker'; continue }
        Test-SkillTree $phys @() "skill='$($Skills[$phys])'"
    }
    if (-not $NoHistory) {
        $logRoots = @($claudeDirs | ForEach-Object { Join-Path $_ 'projects' }) + @($codexDirs | ForEach-Object { Join-Path $_ 'sessions'; Join-Path $_ 'archived_sessions' })
        foreach ($r in $logRoots) { if ([IO.Directory]::Exists($r)) { Find-Logs $r } }
        foreach ($d in (Get-CopilotLogDirs $copilotDirs)) { Find-CopilotLogs $d }
        if ($CopilotUnread.Count) { Note "NOTE: Copilot log files that could not be read, so not checked: $($CopilotUnread.Count) (first: $($CopilotUnread[0]))." }
        $hist = @((Join-Path $userHome '.bash_history'), (Join-Path $userHome '.zsh_history'))
        if ($env:HISTFILE) { $hist += $env:HISTFILE }
        $psrl = Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine'
        if ([IO.Directory]::Exists($psrl)) { $hist += @(Get-FileNames $psrl | Where-Object { $_ -like '*_history.txt' } | ForEach-Object { Join-Path $psrl $_ }) }
        foreach ($h in $hist | Select-Object -Unique) { if ([IO.File]::Exists($h)) { $N.hist++; Read-History $h $false } }
    }
    if ($env:LOCALAPPDATA -and [IO.Directory]::Exists($env:LOCALAPPDATA)) { Test-PayloadFiles $env:LOCALAPPDATA } else { Add-Issue 'LOCALAPPDATA' 'not found' }
    Test-Registry
    Test-Prefetch
    if ($Unread.Count) { Note "NOTE: not readable without administrator rights, so not checked: $($Unread -join ', ')." }
    $distros = @(Get-WslDistros)
    if ($distros.Count) { Note "NOTE: WSL distributions found and not checked: $($distros -join ', '). Run check_agent_skills_windows.py inside each one too." }

    # ---- summary ----
    Note ''
    Note "Checked $($N.locks) lockfiles, $($N.files) skill files, $($N.logs) agent logs, $($N.hist) shell histories, $($N.exe) executables under LOCALAPPDATA."
    Note "Copilot: $($N.copilot) log files searched for command text only (format not parsed)."
    Note "Indicators: $($hostSet.Count) hosts, $($repoSet.Count) repos, $($Hashes.Count) hashes; CSV rows read: $($N.csv)."
    $list = @($Tags.Keys | Sort-Object | ForEach-Object { "$_=$($Tags[$_])" }) -join ', '; if (-not $list) { $list = 'none' }
    Note "Findings: $list; incomplete paths: $($Issues.Count)."
    if (@($Tags.Keys | Where-Object { -not $_.StartsWith('REVIEW') }).Count) { Note 'RESULT: MATCH - campaign indicators found. See SKILL.md for the response steps.' }
    elseif ($Tags.Count) { Note 'RESULT: REVIEW - only heuristic candidates; inspect each listed file.' }
    elseif ($missingIocs.Count) { Note 'RESULT: INCOMPLETE - the JFrog IOC CSVs were not loaded, so skill sources were not checked against the campaign lists. Download them as described in SKILL.md and run again.' }
    elseif ($Issues.Count) { Note 'RESULT: INCOMPLETE - some paths could not be read; no matches in what was read.' }
    elseif (-not $Projects) { Note 'RESULT: NO MATCH (home-level only; no project folder was checked)' }
    else { Note 'RESULT: NO MATCH' }
    Note 'No match is not an all-clear: this checks files and logs only, not network traffic, EDR, Cursor and other IDE chat logs (Copilot logs: command text only), other Windows users, VMs, or remote/cloud sessions.'
    if ($missingIocs.Count -and $Tags.Count) { Note 'NOTE: the JFrog IOC CSVs were not loaded; after acting on the findings, download them and run again.' }
    if ($Tags.Count) { 1 } elseif ($Issues.Count -or $missingIocs.Count) { 2 } else { 0 }
}

$oldEncoding = [Console]::OutputEncoding
try {
    if ([Console]::IsOutputRedirected) { [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false) }  # an agent reads it
    $code = Invoke-Check
} finally { [Console]::OutputEncoding = $oldEncoding }
exit $code
