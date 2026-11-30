# Builds dasiiproxy-setup.exe: zips the project (without tests, runtime
# state or secrets) and compiles Installer.cs with the zip embedded. Needs only
# Windows and the .NET Framework 4 compiler that ships with it (csc.exe).
#   powershell -ExecutionPolicy Bypass -File installers\windows\exe\build.ps1 [-Project <dir>] [-Out <dir>]
# -Project defaults to the repository root, -Out to installers\windows\exe\dist.
param(
    [string]$Project = (Join-Path $PSScriptRoot '..\..\..'),
    [string]$Out = (Join-Path $PSScriptRoot 'dist')
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

$Project = (Resolve-Path $Project).Path
if (-not (Test-Path (Join-Path $Project 'server.js'))) { throw "server.js not found: $Project" }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path $Out).Path

# Top-level folders and files that never go into the payload.
$skipDirs  = @('.git', '.github', 'node_modules', 'test', 'bench', 'logs', 'coverage', 'graphify-out', '.claude', 'data')
$skipFiles = @('config.json', 'secrets.json', 'vhosts.json', 'blacklist.json', 'dpsessions.json', 'visit_stats.json',
               'priority_sites.json', 'setup-token', 'workspaces.json', 'stats.json', 'audit.log', 'cloudflare-ips.json')

$zipPath = Join-Path $Out 'payload.zip'
if (Test-Path $zipPath) { Remove-Item $zipPath }
$fs = [IO.File]::Create($zipPath)
$zip = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)
$count = 0
# In a git checkout only tracked files are packed, so ignored local files
# (.env, editor and tool folders) never end up in the exe; the skip lists
# below still apply. Outside git every file is considered.
$files = $null
if ((Test-Path (Join-Path $Project '.git')) -and (Get-Command git -ErrorAction SilentlyContinue)) {
    $tracked = @(git -C $Project -c core.quotePath=false ls-files)
    if ($LASTEXITCODE -eq 0 -and $tracked.Count -gt 0) {
        $files = $tracked | ForEach-Object { Get-Item -LiteralPath (Join-Path $Project $_) -Force -ErrorAction SilentlyContinue } | Where-Object { $_ -and -not $_.PSIsContainer }
    }
}
if (-not $files) { $files = Get-ChildItem $Project -Recurse -File -Force }
try {
    $files | ForEach-Object {
        $rel = $_.FullName.Substring($Project.Length).TrimStart('\')
        $top = $rel.Split('\')[0]
        if ($skipDirs -contains $top) { return }
        # The output dir may sit inside the project (the default -Out): never
        # pack the zip being written or older builds.
        if ($_.FullName.StartsWith($Out + '\', [StringComparison]::OrdinalIgnoreCase)) { return }
        if ($skipFiles -contains $_.Name -and $rel -eq $_.Name) { return }
        if ($_.Extension -in '.log', '.sqlite', '.db', '.exe') { return }
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $_.FullName, $rel.Replace('\', '/'), 'Optimal') | Out-Null
        $count++
    }
} finally {
    $zip.Dispose(); $fs.Dispose()
}
Write-Host "payload.zip: $count files"

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw "csc.exe not found: $csc" }
$exe = Join-Path $Out 'dasiiproxy-setup.exe'
& $csc /nologo /optimize /target:exe "/out:$exe" "/win32manifest:$PSScriptRoot\app.manifest" `
    "/resource:$zipPath,payload.zip" /r:System.IO.Compression.dll "$PSScriptRoot\Installer.cs"
if ($LASTEXITCODE -ne 0) { throw 'compile failed' }
Write-Host "Built: $exe"
