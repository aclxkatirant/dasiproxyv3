# dasiiproxy installer and updater for Windows (PM2).
#
#   iwr https://raw.githubusercontent.com/mcnkc/dasiproxyv3/main/installers/windows/install.ps1 -OutFile install.ps1
#   notepad install.ps1        # read it first
#   powershell -ExecutionPolicy Bypass -File install.ps1
#
# Environment options: DASIIPROXY_REPO, DASIIPROXY_REF (default main; pin a
# tag in production), DASIIPROXY_COMMIT (expected HEAD), DASIIPROXY_YES=1.
# Code lives in C:\Program Files\dasiiproxy, data in C:\ProgramData\dasiiproxy
# (never deleted), backups in C:\ProgramData\dasiiproxy-backups.
# It also registers the update agent (scheduled task dasiiproxy-update, as
# this user), which lets the dashboard install another release tag; see
# docs/updates.md.
# Messages are Turkish (user-facing); comments are English.
#
# Windows Server notes:
# - The code dir is under Program Files. Its inherited ACLs already allow
#   only Administrators/SYSTEM to write and Users to read, so the script does
#   not rewrite them (rewriting a new dir under C:\ failed on hardened
#   servers with "Access is denied").
# - ACL grants use SIDs, never account names: names fail on domain accounts
#   and localized Windows ("No mapping between account names and security
#   IDs"), which aborted the whole install under $ErrorActionPreference=Stop.
# - git runs with safe.directory set for the code dir: an Administrators-owned
#   checkout otherwise fails on update with "detected dubious ownership".
# - Installs from older versions in C:\dasiiproxy are migrated once: state
#   files move to the data dir and the PM2 entry is pointed at the new code.
#   Only when no one but administrators can write C:\dasiiproxy and each
#   file: any user may create that folder or plant files in it.

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Windows PowerShell started from PowerShell 7 inherits PS 7's module path
# and cannot autoload its own modules (Get-Acl, Compress-Archive). PS 7 can
# live anywhere (Program Files, a Store package), so the path is rebuilt from
# Windows PowerShell's own modules and the machine-wide setting.
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    $machinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
    $env:PSModulePath = ((@("$PSHOME\Modules") + ($machinePath -split ';')) | Where-Object { $_ }) -join ';'
}

$Repo       = if ($env:DASIIPROXY_REPO) { $env:DASIIPROXY_REPO } else { 'https://github.com/mcnkc/dasiproxyv3.git' }
$Ref        = if ($env:DASIIPROXY_REF) { $env:DASIIPROXY_REF } else { 'main' }
$CodeDir    = Join-Path $env:ProgramFiles 'dasiiproxy'
$OldCodeDir = 'C:\dasiiproxy'
$DataDir    = Join-Path $env:ProgramData 'dasiiproxy'
$BackupDir  = Join-Path $env:ProgramData 'dasiiproxy-backups'
$MinNode    = 22
$SafeDir    = "safe.directory=$($CodeDir.Replace('\', '/'))"

function Fail($msg) { Write-Host "Hata: $msg" -ForegroundColor Red; exit 1 }
function Invoke-Checked {
    param([string]$File, [string[]]$Arguments)
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { Fail "$File $($Arguments -join ' ') başarısız oldu (çıkış kodu $LASTEXITCODE)." }
}
# git inside the code dir, trusted explicitly (see header).
function Invoke-Git {
    param([string[]]$Arguments)
    Invoke-Checked git (@('-c', $SafeDir, '-C', $CodeDir) + $Arguments)
}
# The PM2 entry named dasiiproxy, or $null. `pm2 ping` starts the daemon
# first: the call that spawns it prints a banner on stdout, which is not
# JSON. ForEach-Object unrolls the parsed array, which Windows PowerShell 5.1
# emits as a single object (an empty list then breaks $_.name under
# StrictMode, and other apps' entries would be matched too).
function Get-Pm2App {
    pm2 ping *> $null
    $apps = @((pm2 jlist | Out-String) | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.name -eq 'dasiiproxy' })
    if ($apps.Count -gt 0) { $apps[0] } else { $null }
}
# True when state may be taken from $Path: it is not a reparse point, it is
# owned by Administrators, SYSTEM or $UserSid, and nobody else may write,
# delete or re-permission it. Any user may create folders under C:\, and a
# folder an administrator creates there inherits Modify for Authenticated
# Users, so the owner alone proves nothing. Used for C:\dasiiproxy and again
# for each file right before it is copied.
function Test-AdminOnly {
    param([string]$Path, [string]$UserSid)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    $trusted = @('S-1-5-32-544', 'S-1-5-18', $UserSid)
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { return $false }
    # WriteData, AppendData, WriteExtendedAttributes, DeleteSubdirectoriesAndFiles,
    # WriteAttributes, Delete, ChangePermissions, TakeOwnership, GenericAll,
    # GenericWrite.
    $writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        # Inherit-only entries do not apply to $Path itself; files are checked one by one.
        if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if ((([int64]$rule.FileSystemRights) -band $writeMask) -and ($rule.IdentityReference.Value -notin $trusted)) { return $false }
    }
    return $true
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail 'PowerShell yönetici olarak çalıştırılmalı (sağ tık > Yönetici olarak çalıştır).'
}

foreach ($cmd in 'git', 'node', 'npm') {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { Fail "$cmd kurulu değil." }
}
$nodeMajor = [int](node -p "process.versions.node.split('.')[0]")
if ($nodeMajor -lt $MinNode) { Fail "Node.js v$nodeMajor çok eski; en az v$MinNode gerekli." }

$userSid = $identity.User.Value
$mode = if (Test-Path (Join-Path $CodeDir '.git')) { 'update' } else { 'install' }
$oldTrusted = Test-AdminOnly $OldCodeDir $userSid
if ((Test-Path $OldCodeDir) -and -not $oldTrusted) {
    Write-Host "Uyarı: $OldCodeDir yalnızca yöneticilerin yazabildiği bir klasör değil; içindeki dosyalar taşınmayacak. Eski bir kurulumsa durum dosyalarını kontrol edip $DataDir altına elle taşıyın." -ForegroundColor Yellow
}
$migrating = ($mode -eq 'install') -and $oldTrusted -and (Test-Path (Join-Path $OldCodeDir 'server.js'))
Write-Host '--- dasiiproxy kurulumu ---' -ForegroundColor Cyan
Write-Host ("  kip:         " + $(if ($mode -eq 'update') { 'güncelleme' } elseif ($migrating) { "taşıma ($OldCodeDir -> $CodeDir)" } else { 'yeni kurulum' }))
Write-Host "  kaynak:      $Repo ($Ref)"
Write-Host "  kod dizini:  $CodeDir"
Write-Host "  veri dizini: $DataDir (korunur, silinmez)"
if ($env:DASIIPROXY_YES -ne '1') {
    $answer = Read-Host 'Devam edilsin mi? (e/H)'
    if ($answer -notmatch '^(e|evet|y)$') { Write-Host 'İptal edildi.'; exit 0 }
}

# Test-AdminOnly for $Dir and every file and folder below it (junctions and
# symlinks fail Test-AdminOnly, so none is followed).
function Test-TreeAdminOnly([string]$Dir) {
    if (-not (Test-AdminOnly $Dir $userSid)) { return $false }
    $stack = New-Object System.Collections.Stack
    $stack.Push($Dir)
    while ($stack.Count) {
        foreach ($e in [IO.Directory]::GetFileSystemEntries($stack.Pop())) {
            if (-not (Test-AdminOnly $e $userSid)) { return $false }
            if ([IO.File]::GetAttributes($e) -band [IO.FileAttributes]::Directory) { $stack.Push($e) }
        }
    }
    return $true
}

# Creates $Dir with a protected ACL (Administrators, SYSTEM, the user) in one
# step: a folder created plainly in ProgramData inherits "Users may create
# files" and could be filled before its ACL is set. Windows PowerShell has
# the .NET Framework overload; PowerShell 7 the FileSystemAclExtensions one.
function New-AdminDir([string]$Dir) {
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18', $userSid) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
        $sec.AddAccessRule($rule)
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop') { [void][IO.Directory]::CreateDirectory($Dir, $sec) }
    else { [System.IO.FileSystemAclExtensions]::Create((New-Object IO.DirectoryInfo $Dir), $sec) }
}

# Only Administrators, SYSTEM and the current user (PM2 runs as that user)
# may read the data dir and the backups (they hold secrets.json). Any user may
# create a folder in ProgramData first and fill it (plugins/, config.json), so
# an existing dir is used only when it is already admin-only with no junction
# or symlink inside and everything in it is admin-only too; otherwise the
# install stops before touching anything. A dir this run creates gets its ACL
# at creation and must be ours and empty. Then: owner Administrators,
# explicit entries reset, the grants by SID (see header), everything inside
# reset to inherit them, and the result checked.
function Protect-Dir([string]$Dir) {
    if (Test-Path -LiteralPath $Dir) {
        if (-not (Test-TreeAdminOnly $Dir)) {
            Fail "$Dir önceden oluşturulmuş ve yalnızca yöneticilerin yazabildiği bir klasör değil (ya da içinde bağlantı var); içeriğine güvenilmedi. Klasörü inceleyip silin ya da taşıyın, sonra tekrar deneyin."
        }
    } else {
        New-AdminDir $Dir
        $owner = (Get-Acl -LiteralPath $Dir).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if (($owner -notin @('S-1-5-32-544', 'S-1-5-18', $userSid)) -or @(Get-ChildItem -LiteralPath $Dir -Force).Count) {
            Fail "$Dir oluşturulurken başka biri tarafından değiştirildi."
        }
    }
    icacls $Dir /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
    icacls $Dir /reset /C /Q | Out-Null
    icacls $Dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${userSid}:(OI)(CI)F" /C /Q | Out-Null
    # Everything inside inherits the dir's entries. Never /inheritance:r with
    # /T: it strips the inherited entries of every file, and an (OI)(CI)
    # grant does not apply to a file, so 3.2.2 left existing files with an
    # empty ACL. This reset also repairs those files.
    icacls (Join-Path $Dir '*') /reset /T /C /Q | Out-Null
    if (-not (Test-AdminOnly $Dir $userSid)) { Fail "$Dir yalnızca yöneticilerin yazabildiği hale getirilemedi." }
}
Protect-Dir $DataDir
Protect-Dir $BackupDir
New-Item -ItemType Directory -Force -Path (Join-Path $DataDir 'logs') | Out-Null

$prevCommit = $null
if ($mode -eq 'install') {
    Write-Host 'Depo indiriliyor...' -ForegroundColor Cyan
    Invoke-Checked git @('-c', $SafeDir, 'clone', '--quiet', $Repo, $CodeDir)
} else {
    $prevCommit = (git -c $SafeDir -C $CodeDir rev-parse HEAD).Trim()
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $zip = Join-Path $BackupDir "data-$stamp.zip"
    Write-Host "Veriler yedekleniyor: $zip" -ForegroundColor Cyan
    Compress-Archive -Path (Join-Path $DataDir '*') -DestinationPath $zip -Force -ErrorAction SilentlyContinue
}
# No icacls on the code dir: Program Files ACLs are inherited (see header).
Invoke-Git @('fetch', '--quiet', '--tags', 'origin')
Invoke-Git @('checkout', '--quiet', '--force', $Ref)
git -c $SafeDir -C $CodeDir show-ref --verify --quiet "refs/remotes/origin/$Ref"
if ($LASTEXITCODE -eq 0) { Invoke-Git @('reset', '--quiet', '--hard', "origin/$Ref") }
if ($env:DASIIPROXY_COMMIT) {
    $head = (git -c $SafeDir -C $CodeDir rev-parse HEAD).Trim()
    if ($head -ne $env:DASIIPROXY_COMMIT) { Fail "commit uyuşmuyor: beklenen $($env:DASIIPROXY_COMMIT), gelen $head" }
}

# v2 kept state next to the code and older v3 used C:\dasiiproxy; move state
# into the data dir once. The old code dir itself is left for the user and
# only read when only administrators can write it (see Test-AdminOnly), each
# file checked again right before its copy. Files are copied, not moved, so
# they get the data dir's ACL and owner instead of keeping their own.
$stateDirs = @($CodeDir)
if ($oldTrusted) { $stateDirs += $OldCodeDir }
foreach ($dir in $stateDirs) {
    foreach ($f in 'config.json', 'secrets.json', 'vhosts.json', 'blacklist.json', 'dpsessions.json', 'visit_stats.json', 'priority_sites.json') {
        $src = Join-Path $dir $f
        $dst = Join-Path $DataDir $f
        if ((Test-Path -LiteralPath $src) -and -not (Test-Path -LiteralPath $dst)) {
            if (($dir -eq $OldCodeDir) -and -not (Test-AdminOnly $src $userSid)) {
                Write-Host "Uyarı: $src başka kullanıcılarca değiştirilebiliyor; taşınmadı." -ForegroundColor Yellow
                continue
            }
            Copy-Item -LiteralPath $src $dst
            Remove-Item -LiteralPath $src
        }
    }
}
if (-not (Test-Path (Join-Path $DataDir 'config.json'))) {
    Copy-Item (Join-Path $CodeDir 'config.example.json') (Join-Path $DataDir 'config.json')
}

Write-Host 'Bağımlılıklar yükleniyor (npm ci --omit=dev)...' -ForegroundColor Cyan
Push-Location $CodeDir
try { Invoke-Checked npm @('ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund') } finally { Pop-Location }

$env:DASIIPROXY_DATA_DIR = $DataDir
if (($mode -eq 'install') -and -not $migrating) {
    Write-Host 'Yapılandırma sihirbazı başlatılıyor...' -ForegroundColor Cyan
    Invoke-Checked node @((Join-Path $CodeDir 'setup.js'))
}

if (-not (Get-Command pm2 -ErrorAction SilentlyContinue)) {
    Write-Host 'pm2 kuruluyor...' -ForegroundColor Yellow
    Invoke-Checked npm @('install', '-g', 'pm2', 'pm2-windows-startup')
    Invoke-Checked pm2-startup @('install')
}

$existing = Get-Pm2App
# An entry from the old C:\dasiiproxy layout runs the old server.js; a
# restart would keep the old code, so it is replaced.
if ($existing -and -not ([string]$existing.pm2_env.pm_exec_path).StartsWith("$CodeDir\", [StringComparison]::OrdinalIgnoreCase)) {
    Write-Host "Eski PM2 kaydı ($($existing.pm2_env.pm_exec_path)) yenisiyle değiştiriliyor..." -ForegroundColor Yellow
    Invoke-Checked pm2 @('delete', 'dasiiproxy')
    $existing = $null
}
if ($existing) {
    Invoke-Checked pm2 @('restart', 'dasiiproxy', '--update-env')
} else {
    Invoke-Checked pm2 @('start', (Join-Path $CodeDir 'ecosystem.config.js'))
}
Start-Sleep -Seconds 3
$app = Get-Pm2App
if (-not $app -or $app.pm2_env.status -ne 'online') {
    if ($prevCommit) {
        Write-Host "Yeni sürüm başlamadı; önceki sürüme ($prevCommit) geri dönülüyor..." -ForegroundColor Yellow
        Invoke-Git @('checkout', '--quiet', '--force', $prevCommit)
        Push-Location $CodeDir
        try { Invoke-Checked npm @('ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund') } finally { Pop-Location }
        pm2 restart dasiiproxy --update-env | Out-Null
        # Exit code 3: rolled back (the update agent reports it as such).
        Write-Host "Hata: yeni sürüm başlamadı, önceki sürüme geri alındı; ayrıntı: pm2 logs dasiiproxy" -ForegroundColor Red
        exit 3
    }
    Fail 'servis başlatılamadı; ayrıntı: pm2 logs dasiiproxy'
}
Invoke-Checked pm2 @('save')

# Update agent (docs/updates.md): every minute it looks for a request the
# dashboard wrote into the data dir and runs this script with that tag. It
# runs as this user (PM2 and its process list are this user's), elevated,
# without a stored password (S4U). Re-registered only when its definition
# changed: the agent itself runs this script, and replacing its own task
# mid-run could stop it.
$agentScript = Join-Path $CodeDir 'installers\windows\update-agent.ps1'
if (Test-Path -LiteralPath $agentScript) {
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $agentArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$agentScript`" -Kind ps1"
    $task = Get-ScheduledTask -TaskName 'dasiiproxy-update' -ErrorAction SilentlyContinue
    $same = $task -and (@($task.Actions)[0].Arguments -eq $agentArgs) -and ($task.Principal.UserId -eq $identity.Name -or $task.Principal.UserId -eq $userSid)
    if (-not $same) {
        $a = New-ScheduledTaskAction -Execute $psExe -Argument $agentArgs
        $t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
        $p = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType S4U -RunLevel Highest
        $st = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 45) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        Register-ScheduledTask -TaskName 'dasiiproxy-update' -Action $a -Trigger $t -Principal $p -Settings $st -Force | Out-Null
    }
    $updDir = Join-Path $DataDir 'update'
    New-Item -ItemType Directory -Force -Path $updDir | Out-Null
    $agentJson = '{"kind":"windows-ps1","installedAt":"' + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') + '"}'
    [IO.File]::WriteAllText((Join-Path $updDir 'agent.json'), $agentJson, (New-Object System.Text.UTF8Encoding $false))
    Write-Host 'Güncelleme aracısı hazır: panelden sürüm değiştirilebilir (Güncellemeler).' -ForegroundColor Cyan
}

Write-Host '--- Kurulum tamamlandı ---' -ForegroundColor Green
Write-Host 'Panel: http://127.0.0.1:8081 (yalnızca bu bilgisayardan).'
Write-Host 'Güvenlik: 80/443 portlarını yalnızca Cloudflare IP aralıklarına açın (docs/security.md).'
if ($migrating) { Write-Host "Eski kod dizini $OldCodeDir artık kullanılmıyor; isterseniz silebilirsiniz." -ForegroundColor Yellow }
