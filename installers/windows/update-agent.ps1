# dasiiproxy update agent for Windows. Registered by the installers as the
# scheduled task "dasiiproxy-update", started every minute:
#   - install.ps1 (git + PM2): runs as the installing administrator (S4U,
#     highest privileges), the account PM2 runs under: -Kind ps1
#   - dasiiproxy-setup.exe: runs as SYSTEM, like the service: -Kind exe
#
# It does nothing unless the dashboard wrote
# C:\ProgramData\dasiiproxy\update\request.json. Then it takes the release
# tag from it, checks it against a strict pattern, and runs what an admin
# would run by hand with that tag:
#   ps1: DASIIPROXY_REF=<tag> DASIIPROXY_YES=1 installers\windows\install.ps1
#        (backup, checkout, npm ci, PM2 restart, rollback on failure)
#   exe: download the tag's source zip from GitHub, build the installer
#        from it (installers\windows\exe\build.ps1) and run it with /yes;
#        the previous code is copied aside first and put back on failure.
# Progress goes to update\status.json for the dashboard.
# Messages are Turkish (shown in the dashboard); comments are English. The
# file is saved as UTF-8 with a BOM so Windows PowerShell 5.1 reads them
# right.

param(
    [ValidateSet('ps1', 'exe')]
    [string]$Kind = 'ps1'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Same pattern as src/update/releases.js (TAG_RE).
$TagPattern = '^v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[0-9A-Za-z.]{1,32})?$'
$Repo       = if ($env:DASIIPROXY_UPDATE_REPO) { $env:DASIIPROXY_UPDATE_REPO } else { 'mcnkc/dasiproxyv3' }
$CodeDir    = Join-Path $env:ProgramFiles 'dasiiproxy'
$DataDir    = Join-Path $env:ProgramData 'dasiiproxy'
$UpdDir     = Join-Path $DataDir 'update'
$WorkRoot   = Join-Path (Join-Path $env:ProgramData 'dasiiproxy-backups') 'update'
$RequestFile = Join-Path $UpdDir 'request.json'
$StatusFile  = Join-Path $UpdDir 'status.json'
$Utf8 = New-Object System.Text.UTF8Encoding $false

if (-not (Test-Path -LiteralPath $RequestFile)) { exit 0 }

# One run at a time (the task also ignores overlapping starts).
$mutex = New-Object System.Threading.Mutex($false, 'Global\dasiiproxy-update')
if (-not $mutex.WaitOne(0)) { exit 0 }

$script:Id = ''
$script:Tag = 'v0.0.0'
$script:From = ''
$script:Started = (Get-Date).ToUniversalTime().ToString('o')
$script:LogLines = New-Object System.Collections.Generic.List[string]

function Add-Log([string]$Line) {
    foreach ($l in ($Line -split "`r?`n")) { if ($l.Trim()) { $script:LogLines.Add($l) } }
}

# status.json for the dashboard, written atomically.
function Write-Status([string]$State, [string]$Message) {
    $tail = @($script:LogLines | Select-Object -Last 60)
    $obj = [ordered]@{
        id         = $script:Id
        tag        = $script:Tag
        from       = $script:From
        state      = $State
        startedAt  = $script:Started
        finishedAt = $(if ($State -eq 'running') { $null } else { (Get-Date).ToUniversalTime().ToString('o') })
        message    = $Message
        log        = $tail
    }
    $tmp = "$StatusFile.tmp"
    [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $obj -Depth 3 -Compress), $Utf8)
    Move-Item -LiteralPath $tmp -Destination $StatusFile -Force
}

function Get-CodeVersion {
    try { 'v' + ((Get-Content -Raw -LiteralPath (Join-Path $CodeDir 'package.json')) | ConvertFrom-Json).version } catch { '' }
}

# Runs a program, collecting its output into the log; returns the exit code.
function Invoke-Logged([string]$File, [string[]]$Arguments) {
    $out = [IO.Path]::GetTempFileName()
    $err = [IO.Path]::GetTempFileName()
    try {
        $quoted = $Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
        $p = Start-Process -FilePath $File -ArgumentList $quoted -Wait -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err
        Add-Log (Get-Content -Raw -LiteralPath $out -ErrorAction SilentlyContinue | Out-String)
        Add-Log (Get-Content -Raw -LiteralPath $err -ErrorAction SilentlyContinue | Out-String)
        return $p.ExitCode
    } finally {
        Remove-Item -LiteralPath $out, $err -Force -ErrorAction SilentlyContinue
    }
}

$PowerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

try {
    # The request is read once and removed before anything else happens,
    # so a broken request is not retried every minute.
    $item = Get-Item -LiteralPath $RequestFile -Force
    $raw = $null
    if (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $item.Length -le 4096) {
        $raw = [IO.File]::ReadAllText($RequestFile)
    }
    Remove-Item -LiteralPath $RequestFile -Force
    $script:From = Get-CodeVersion
    $req = $null
    if ($raw) { try { $req = $raw | ConvertFrom-Json } catch { $req = $null } }
    $tag = if ($req -and ($req.PSObject.Properties.Name -contains 'tag')) { [string]$req.tag } else { '' }
    $id = if ($req -and ($req.PSObject.Properties.Name -contains 'id')) { [string]$req.id } else { '' }
    if ($id -match '^[a-f0-9]{1,32}$') { $script:Id = $id }
    if ($tag -cnotmatch $TagPattern) {
        Write-Status 'failed' 'Geçersiz sürüm etiketi; istek yok sayıldı.'
        exit 1
    }
    $script:Tag = $tag
    Write-Status 'running' "Kuruluyor: $tag"

    New-Item -ItemType Directory -Force -Path $WorkRoot | Out-Null
    $work = Join-Path $WorkRoot ((Get-Date).ToString('yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Force -Path $work | Out-Null

    if ($Kind -eq 'ps1') {
        # A copy of the installer: it checks out another commit of the code
        # dir while it runs.
        $src = Join-Path $CodeDir 'installers\windows\install.ps1'
        if (-not (Test-Path -LiteralPath $src)) { $src = Join-Path $CodeDir 'install.ps1' }
        $copy = Join-Path $work 'install.ps1'
        Copy-Item -LiteralPath $src -Destination $copy
        $env:DASIIPROXY_REF = $tag
        $env:DASIIPROXY_YES = '1'
        $code = Invoke-Logged $PowerShellExe @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $copy)
        if ($code -eq 0) {
            Write-Status 'done' "$($script:From) -> $tag kuruldu."
        } else {
            # install.ps1 rolls back on its own when the new version does not
            # start; its output is in the console code page, so the code dir
            # decides what is running now, not the text.
            $now = Get-CodeVersion
            Write-Status 'failed' "Kurulum tamamlanamadı (çıkış kodu $code); çalışan sürüm: $now."
        }
    } else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $zip = Join-Path $work 'source.zip'
        Add-Log "İndiriliyor: https://codeload.github.com/$Repo/zip/refs/tags/$tag"
        Invoke-WebRequest -UseBasicParsing -Uri "https://codeload.github.com/$Repo/zip/refs/tags/$tag" -OutFile $zip
        $srcRoot = Join-Path $work 'source'
        Expand-Archive -LiteralPath $zip -DestinationPath $srcRoot
        $project = @(Get-ChildItem -LiteralPath $srcRoot -Directory)[0].FullName
        $build = Join-Path $project 'installers\windows\exe\build.ps1'
        if (-not (Test-Path -LiteralPath $build)) { throw "build.ps1 bulunamadı: $tag bu güncelleme yöntemini desteklemiyor." }
        $dist = Join-Path $work 'dist'
        Add-Log 'Kurulum programı derleniyor...'
        $code = Invoke-Logged $PowerShellExe @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $build, '-Project', $project, '-Out', $dist)
        if ($code -ne 0) { throw "Derleme başarısız oldu (çıkış kodu $code)." }
        # The running code, kept until the new version is up.
        $prev = Join-Path $work 'previous'
        $null = & robocopy $CodeDir $prev /MIR /NFL /NDL /NJH /NJS /NP /R:1 /W:1
        if ($LASTEXITCODE -ge 8) { throw "Önceki sürüm yedeklenemedi (robocopy $LASTEXITCODE)." }
        $code = Invoke-Logged (Join-Path $dist 'dasiiproxy-setup.exe') @('/yes')
        if ($code -eq 0) {
            Write-Status 'done' "$($script:From) -> $tag kuruldu."
            Remove-Item -LiteralPath $srcRoot, $zip, $dist -Recurse -Force -ErrorAction SilentlyContinue
        } else {
            Add-Log "Yeni sürüm başlamadı; önceki sürüme ($($script:From)) geri dönülüyor..."
            & (Join-Path $env:SystemRoot 'System32\schtasks.exe') /End /TN dasiiproxy | Out-Null
            Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.CommandLine -like "*$CodeDir\server.js*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
            Start-Sleep -Seconds 1
            $null = & robocopy $prev $CodeDir /MIR /NFL /NDL /NJH /NJS /NP /R:2 /W:1
            & (Join-Path $env:SystemRoot 'System32\schtasks.exe') /Run /TN dasiiproxy | Out-Null
            Write-Status 'rolledBack' "$tag başlamadı (çıkış kodu $code); $($script:From) sürümüne geri dönüldü."
        }
    }
    # Keep only the newest work dirs (they hold a copy of the old code).
    Get-ChildItem -LiteralPath $WorkRoot -Directory | Sort-Object Name -Descending | Select-Object -Skip 2 | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
} catch {
    Add-Log $_.Exception.Message
    try { Write-Status 'failed' $_.Exception.Message } catch { }
    exit 1
} finally {
    $mutex.ReleaseMutex()
}
