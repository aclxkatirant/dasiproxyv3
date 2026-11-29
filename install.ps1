# dasiiproxy installer and updater for Windows (PM2).
#
#   iwr https://raw.githubusercontent.com/mcnkc/dasiproxyv3/main/install.ps1 -OutFile install.ps1
#   notepad install.ps1        # read it first
#   powershell -ExecutionPolicy Bypass -File install.ps1
#
# Environment options: DASIIPROXY_REPO, DASIIPROXY_REF (default main; pin a
# tag in production), DASIIPROXY_COMMIT (expected HEAD), DASIIPROXY_YES=1.
# Code lives in C:\Program Files\dasiiproxy, data in C:\ProgramData\dasiiproxy
# (never deleted), backups in C:\ProgramData\dasiiproxy-backups.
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
#   Only when an administrator owns C:\dasiiproxy: any user may create it.

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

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
# True when $Path is owned by Administrators, SYSTEM or $UserSid. Any user may
# create folders under C:\, so a C:\dasiiproxy that someone else owns may be
# planted and its files must not become the service's state.
function Test-AdminOwned {
    param([string]$Path, [string]$UserSid)
    if (-not (Test-Path $Path)) { return $false }
    $owner = (Get-Acl $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    return $owner -in @('S-1-5-32-544', 'S-1-5-18', $UserSid)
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
$oldTrusted = Test-AdminOwned $OldCodeDir $userSid
if ((Test-Path $OldCodeDir) -and -not $oldTrusted) {
    Write-Host "Uyarı: $OldCodeDir yöneticiye ait değil; içindeki dosyalar taşınmayacak. Eski bir kurulumsa durum dosyalarını $DataDir altına elle taşıyın." -ForegroundColor Yellow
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

New-Item -ItemType Directory -Force -Path $DataDir, (Join-Path $DataDir 'logs'), $BackupDir | Out-Null
# Only Administrators, SYSTEM and the current user may read the data dir.
# The user is granted by SID (see header); a partial failure is not fatal.
icacls $DataDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${userSid}:(OI)(CI)F" /T /C /Q | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "Uyarı: $DataDir izinleri tam ayarlanamadı (icacls çıkış kodu $LASTEXITCODE); kurulum devam ediyor." -ForegroundColor Yellow }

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
# only read when an administrator owns it (see Test-AdminOwned). Files are
# copied, not moved, so they get the data dir's ACL and owner instead of
# keeping their own.
$stateDirs = @($CodeDir)
if ($oldTrusted) { $stateDirs += $OldCodeDir }
foreach ($dir in $stateDirs) {
    foreach ($f in 'config.json', 'secrets.json', 'vhosts.json', 'blacklist.json', 'dpsessions.json', 'visit_stats.json', 'priority_sites.json') {
        $src = Join-Path $dir $f
        $dst = Join-Path $DataDir $f
        if ((Test-Path $src) -and -not (Test-Path $dst)) {
            Copy-Item $src $dst
            Remove-Item $src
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
    }
    Fail 'servis başlatılamadı; ayrıntı: pm2 logs dasiiproxy'
}
Invoke-Checked pm2 @('save')

Write-Host '--- Kurulum tamamlandı ---' -ForegroundColor Green
Write-Host 'Panel: http://127.0.0.1:8081 (yalnızca bu bilgisayardan).'
Write-Host 'Güvenlik: 80/443 portlarını yalnızca Cloudflare IP aralıklarına açın (docs/security.md).'
if ($migrating) { Write-Host "Eski kod dizini $OldCodeDir artık kullanılmıyor; isterseniz silebilirsiniz." -ForegroundColor Yellow }
