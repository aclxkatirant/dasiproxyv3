# dasiiproxy installer and updater for Windows (PM2).
#
#   iwr https://raw.githubusercontent.com/mcnkc/dasiproxyv3/main/install.ps1 -OutFile install.ps1
#   notepad install.ps1        # read it first
#   powershell -ExecutionPolicy Bypass -File install.ps1
#
# Environment options: DASIIPROXY_REPO, DASIIPROXY_REF (default main; pin a
# tag in production), DASIIPROXY_COMMIT (expected HEAD), DASIIPROXY_YES=1.
# Code lives in C:\dasiiproxy, data in C:\ProgramData\dasiiproxy (never
# deleted), backups in C:\ProgramData\dasiiproxy-backups.
# Messages are Turkish (user-facing); comments are English.

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Repo      = if ($env:DASIIPROXY_REPO) { $env:DASIIPROXY_REPO } else { 'https://github.com/mcnkc/dasiproxyv3.git' }
$Ref       = if ($env:DASIIPROXY_REF) { $env:DASIIPROXY_REF } else { 'main' }
$CodeDir   = 'C:\dasiiproxy'
$DataDir   = Join-Path $env:ProgramData 'dasiiproxy'
$BackupDir = Join-Path $env:ProgramData 'dasiiproxy-backups'
$MinNode   = 22

function Fail($msg) { Write-Host "Hata: $msg" -ForegroundColor Red; exit 1 }
function Invoke-Checked {
    param([string]$File, [string[]]$Arguments)
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { Fail "$File $($Arguments -join ' ') başarısız oldu (çıkış kodu $LASTEXITCODE)." }
}

foreach ($cmd in 'git', 'node', 'npm') {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { Fail "$cmd kurulu değil." }
}
$nodeMajor = [int](node -p "process.versions.node.split('.')[0]")
if ($nodeMajor -lt $MinNode) { Fail "Node.js v$nodeMajor çok eski; en az v$MinNode gerekli." }

$mode = if (Test-Path (Join-Path $CodeDir '.git')) { 'update' } else { 'install' }
Write-Host '--- dasiiproxy kurulumu ---' -ForegroundColor Cyan
Write-Host ("  kip:         " + $(if ($mode -eq 'update') { 'güncelleme' } else { 'yeni kurulum' }))
Write-Host "  kaynak:      $Repo ($Ref)"
Write-Host "  kod dizini:  $CodeDir"
Write-Host "  veri dizini: $DataDir (korunur, silinmez)"
if ($env:DASIIPROXY_YES -ne '1') {
    $answer = Read-Host 'Devam edilsin mi? (e/H)'
    if ($answer -notmatch '^(e|evet|y)$') { Write-Host 'İptal edildi.'; exit 0 }
}

New-Item -ItemType Directory -Force -Path $DataDir, (Join-Path $DataDir 'logs'), $BackupDir | Out-Null
# Only Administrators, SYSTEM and the current user may read the data dir.
icacls $DataDir /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "${env:USERNAME}:(OI)(CI)F" | Out-Null

$prevCommit = $null
if ($mode -eq 'install') {
    Write-Host 'Depo indiriliyor...' -ForegroundColor Cyan
    Invoke-Checked git @('clone', '--quiet', $Repo, $CodeDir)
} else {
    $prevCommit = (git -C $CodeDir rev-parse HEAD).Trim()
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $zip = Join-Path $BackupDir "data-$stamp.zip"
    Write-Host "Veriler yedekleniyor: $zip" -ForegroundColor Cyan
    Compress-Archive -Path (Join-Path $DataDir '*') -DestinationPath $zip -Force -ErrorAction SilentlyContinue
}
# Only Administrators and SYSTEM may change the code; users can read/run it.
icacls $CodeDir /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" /T /Q | Out-Null
if ($LASTEXITCODE -ne 0) { Fail "$CodeDir izinleri ayarlanamadı." }
Invoke-Checked git @('-C', $CodeDir, 'fetch', '--quiet', '--tags', 'origin')
Invoke-Checked git @('-C', $CodeDir, 'checkout', '--quiet', '--force', $Ref)
git -C $CodeDir show-ref --verify --quiet "refs/remotes/origin/$Ref"
if ($LASTEXITCODE -eq 0) { Invoke-Checked git @('-C', $CodeDir, 'reset', '--quiet', '--hard', "origin/$Ref") }
if ($env:DASIIPROXY_COMMIT) {
    $head = (git -C $CodeDir rev-parse HEAD).Trim()
    if ($head -ne $env:DASIIPROXY_COMMIT) { Fail "commit uyuşmuyor: beklenen $($env:DASIIPROXY_COMMIT), gelen $head" }
}

# v2 kept state next to the code; move it into the data dir once.
foreach ($f in 'config.json', 'secrets.json', 'vhosts.json', 'blacklist.json', 'dpsessions.json', 'visit_stats.json', 'priority_sites.json') {
    $src = Join-Path $CodeDir $f
    $dst = Join-Path $DataDir $f
    if ((Test-Path $src) -and -not (Test-Path $dst)) { Move-Item $src $dst }
}
if (-not (Test-Path (Join-Path $DataDir 'config.json'))) {
    Copy-Item (Join-Path $CodeDir 'config.example.json') (Join-Path $DataDir 'config.json')
}

Write-Host 'Bağımlılıklar yükleniyor (npm ci --omit=dev)...' -ForegroundColor Cyan
Push-Location $CodeDir
try { Invoke-Checked npm @('ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund') } finally { Pop-Location }

$env:DASIIPROXY_DATA_DIR = $DataDir
if ($mode -eq 'install') {
    Write-Host 'Yapılandırma sihirbazı başlatılıyor...' -ForegroundColor Cyan
    Invoke-Checked node @((Join-Path $CodeDir 'setup.js'))
}

if (-not (Get-Command pm2 -ErrorAction SilentlyContinue)) {
    Write-Host 'pm2 kuruluyor...' -ForegroundColor Yellow
    Invoke-Checked npm @('install', '-g', 'pm2', 'pm2-windows-startup')
    Invoke-Checked pm2-startup @('install')
}

pm2 describe dasiiproxy *> $null
if ($LASTEXITCODE -eq 0) {
    Invoke-Checked pm2 @('restart', 'dasiiproxy', '--update-env')
} else {
    Invoke-Checked pm2 @('start', (Join-Path $CodeDir 'ecosystem.config.js'))
}
Start-Sleep -Seconds 3
$status = (pm2 jlist | ConvertFrom-Json | Where-Object { $_.name -eq 'dasiiproxy' }).pm2_env.status
if ($status -ne 'online') {
    if ($prevCommit) {
        Write-Host "Yeni sürüm başlamadı; önceki sürüme ($prevCommit) geri dönülüyor..." -ForegroundColor Yellow
        Invoke-Checked git @('-C', $CodeDir, 'checkout', '--quiet', '--force', $prevCommit)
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
