'use strict';

// The Windows installer (installers/windows/exe): static checks everywhere, and a
// real build on Windows when the .NET Framework compiler is present. Running
// the exe needs elevation (requireAdministrator), so CI runs /extract in its
// own job (.github/workflows/ci.yml, installer-windows).

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const DIR = path.join(__dirname, '..', 'installers', 'windows', 'exe');
const cs = fs.readFileSync(path.join(DIR, 'Installer.cs'), 'utf8');
const build = fs.readFileSync(path.join(DIR, 'build.ps1'), 'utf8');
const manifest = fs.readFileSync(path.join(DIR, 'app.manifest'), 'utf8');

test('installer: asks for elevation and guards the payload extraction', () => {
    assert.match(manifest, /requestedExecutionLevel level="requireAdministrator"/);
    // zip-slip: every entry must resolve inside the target directory
    assert.match(cs, /if \(!dest\.StartsWith\(root, StringComparison\.OrdinalIgnoreCase\)\) continue;/);
});

test('installer: ACLs by SID, data kept on uninstall, state migrated not overwritten', () => {
    assert.match(cs, /\*S-1-5-32-544:\(OI\)\(CI\)F \*S-1-5-18:\(OI\)\(CI\)F/);
    assert.match(cs, /WindowsIdentity\.GetCurrent\(\)\.User\.Value/);
    assert.doesNotMatch(cs, /\/grant[^"]*(Administrators|Yöneticiler|SYSTEM:)/, 'grants by account name break on localized Windows');
    const uninstall = cs.slice(cs.indexOf('static void Uninstall()'), cs.indexOf('static int Main('));
    assert.doesNotMatch(uninstall, /Directory\.Delete\(DataDir/);
    // Copied, not moved: a moved file keeps its owner and ACL.
    assert.doesNotMatch(cs, /File\.Move\(/);
    assert.match(cs, /File\.Copy\(src, dst\);\s*File\.Delete\(src\);/);
});

test('installer: the payload leaves out secrets, runtime state, tests and git', () => {
    for (const f of ['secrets.json', 'config.json', 'vhosts.json', 'setup-token', 'workspaces.json']) assert.match(build, new RegExp(`'${f.replace('.', '\\.')}'`), f);
    for (const d of ['.git', 'test', 'node_modules', 'logs']) assert.match(build, new RegExp(`'${d.replace('.', '\\.')}'`), d);
});

test('installer: sets up the update agent as SYSTEM, only when missing or changed, never a browser unattended', () => {
    assert.ok(cs.includes('@"installers\\windows\\update-agent.ps1"'));
    assert.ok(cs.includes('-Kind exe'));
    assert.ok(cs.includes("New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount"));
    assert.ok(cs.includes('-MultipleInstances IgnoreNew'));
    assert.ok(cs.includes("Arguments -eq $args0 -and $task.Principal.UserId -eq 'SYSTEM') { exit 0 }"));
    assert.ok(cs.includes('\\"kind\\":\\"windows-exe\\"'));
    assert.ok(cs.includes('if (!AssumeYes) { try { Process.Start(url); }'));
    const uninstall = cs.slice(cs.indexOf('static bool Uninstall()'), cs.indexOf('static int Main('));
    assert.ok(uninstall.includes('UpdateTaskName'));
});

const csc = process.platform === 'win32' && path.join(process.env.WINDIR || 'C:\\Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
test('installer: build.ps1 compiles the exe with the project inside', { skip: !(csc && fs.existsSync(csc)) && 'needs Windows with the .NET Framework 4 compiler', timeout: 240000 }, () => {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-setup-'));
    try {
        const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(DIR, 'build.ps1'), '-Out', out], { encoding: 'utf8' });
        assert.equal(r.status, 0, r.stdout + r.stderr);
        assert.ok(fs.statSync(path.join(out, 'dasiiproxy-setup.exe')).size > 100000);
        const list = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `Add-Type -AssemblyName System.IO.Compression.FileSystem; ([IO.Compression.ZipFile]::OpenRead('${path.join(out, 'payload.zip')}')).Entries | ForEach-Object { $_.FullName }`], { encoding: 'utf8' });
        const entries = list.stdout.split(/\r?\n/).filter(Boolean);
        for (const must of ['server.js', 'setup.js', 'config.example.json', 'dashboard.html', 'locales/tr.json', 'src/app.js', 'installers/windows/update-agent.ps1']) assert.ok(entries.includes(must), `missing ${must}`);
        for (const e of entries) {
            assert.doesNotMatch(e, /^(test|\.git|node_modules)\//, e);
            assert.notEqual(e, 'secrets.json');
            assert.notEqual(e, 'config.json');
        }
    } finally {
        fs.rmSync(out, { recursive: true, force: true });
    }
});

test('installer: elevated process never resolves a tool by bare name', () => {
    // Every process starts by full path with System32 as working directory.
    assert.match(cs, /WorkingDirectory = Sys/);
    assert.doesNotMatch(cs, /(Run|Capture)\("(powershell|icacls|schtasks|cmd|where|winget)(\.exe)?"/);
    assert.doesNotMatch(cs, /where\.exe/);
    assert.match(cs, /New-ScheduledTaskAction -Execute '" \+ Path\.Combine\(Sys, "cmd\.exe"\)/);
});

test('installer: data and backup dirs are taken over and checked; old dir only when admin-only', () => {
    assert.match(cs, /\/setowner \*S-1-5-32-544/);
    assert.match(cs, /static void PrepareData\(bool oldTrusted\)\s*\{[\s\S]*?SecureDir\(DataDir\);/);
    assert.match(cs, /SecureDir\(BackupDir\);/);
    assert.match(cs, /bool oldTrusted = AdminOnly\(OldCodeDir, me\);/);
    assert.match(cs, /if \(dir == OldCodeDir && !AdminOnly\(src, me\)\)/);
    // The SYSTEM service must not run a node.exe from a user-writable folder.
    assert.match(cs, /if \(!AdminOnly\(node, null\) \|\| !AdminOnly\(Path\.GetDirectoryName\(node\), null\)\)/);
    // Not over an install.ps1 checkout; a cancel is exit code 2.
    assert.match(cs, /Directory\.Exists\(Path\.Combine\(CodeDir, "\.git"\)\)/);
    assert.match(cs, /return done \? 0 : 2;/);
});

// AdminOnly compiled on its own (PowerShell's Add-Type, C# 5) and run on real
// folders: no elevation needed, the test owns what it creates.
test('installer: AdminOnly rejects writable folders, writable files and junctions', { skip: process.platform !== 'win32' && 'needs Windows', timeout: 60000 }, () => {
    const pick = (re) => {
        const m = cs.match(re);
        assert.ok(m, String(re));
        return m[0];
    };
    const src = [
        'using System; using System.Collections.Generic; using System.IO; using System.Security.AccessControl; using System.Security.Principal;',
        'public static class AclCheck {',
        pick(/ {4}static readonly string\[\] AdminSids = [^\n]+\n/),
        pick(/ {4}const FileSystemRights WriteRights = [\s\S]*?;\n/),
        pick(/ {4}const int GenericWriteOrAll = [^\n]+\n/),
        pick(/ {4}static bool AdminOnly\(string path, string extraSid\)\n {4}\{[\s\S]*?\n {4}\}\n/).replace('static bool AdminOnly', 'public static bool AdminOnly'),
        '}',
    ].join('\n');
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'inst-acl-'));
    try {
        fs.writeFileSync(path.join(base, 'AclCheck.cs'), src);
        const ps = [
            "$ErrorActionPreference = 'Stop'",
            `Add-Type -TypeDefinition ([IO.File]::ReadAllText('${path.join(base, 'AclCheck.cs')}'))`,
            `$base = '${base}'`,
            '$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value',
            "$d = Join-Path $base 'old'; New-Item -ItemType Directory $d | Out-Null",
            "icacls $d /inheritance:r /grant:r \"*${me}:(OI)(CI)F\" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null",
            "$f = Join-Path $d 'secrets.json'; Set-Content $f '{}'",
            "'dir=' + [AclCheck]::AdminOnly($d, $me)",
            "'file=' + [AclCheck]::AdminOnly($f, $me)",
            "'notme=' + [AclCheck]::AdminOnly($d, $null)",
            "$w = Join-Path $d 'config.json'; Set-Content $w '{}'; icacls $w /grant '*S-1-1-0:(W)' | Out-Null",
            "'worldfile=' + [AclCheck]::AdminOnly($w, $me)",
            "$m = Join-Path $base 'modify'; New-Item -ItemType Directory $m | Out-Null; icacls $m /grant '*S-1-5-11:(OI)(CI)M' | Out-Null",
            "'authdir=' + [AclCheck]::AdminOnly($m, $me)",
            "$j = Join-Path $base 'junction'; New-Item -ItemType Junction -Path $j -Target $d | Out-Null",
            "'junction=' + [AclCheck]::AdminOnly($j, $me)",
            "'missing=' + [AclCheck]::AdminOnly((Join-Path $base 'nope'), $me)",
            "'system32=' + [AclCheck]::AdminOnly((Join-Path $env:SystemRoot 'System32'), $null)",
            // The official Node.js MSI layout must pass, or every normal install is refused.
            "$n = Join-Path $env:ProgramFiles 'nodejs'; 'nodejs=' + ((-not (Test-Path (Join-Path $n 'node.exe'))) -or ([AclCheck]::AdminOnly($n, $null) -and [AclCheck]::AdminOnly((Join-Path $n 'node.exe'), $null)))",
        ].join('\n');
        const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath'));
        const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8', env });
        assert.equal(r.status, 0, r.stdout + r.stderr);
        assert.deepEqual(r.stdout.trim().split(/\r?\n/), ['dir=True', 'file=True', 'notme=False', 'worldfile=False', 'authdir=False', 'junction=False', 'missing=False', 'system32=True', 'nodejs=True']);
    } finally {
        fs.rmSync(base, { recursive: true, force: true });
    }
});

test('installer: a pre-created data dir is refused before anything is stopped; no winget', () => {
    const install = cs.slice(cs.indexOf('static bool Install()'), cs.indexOf('static bool Uninstall()'));
    const check = install.indexOf('RequireSafeExisting(DataDir, me);');
    assert.ok(check > 0, 'Install checks the data dir');
    assert.ok(check < install.indexOf('StopService();') && check < install.indexOf('Extract(CodeDir);'), 'before the service is stopped or files unpacked');
    // The whole tree, not just the root; a new dir gets its ACL at creation.
    assert.match(cs, /if \(!TreeAdminOnly\(dir, me\)\)/);
    assert.match(cs, /CreateAdminDir\(dir\);/);
    assert.match(cs, /Directory\.CreateDirectory\(dir, sec\);/);
    // A dir this run creates must be ours and empty.
    assert.match(cs, /Directory\.GetFileSystemEntries\(dir\)\.Length > 0/);
    // winget sits in the user's profile; it must not run elevated.
    assert.doesNotMatch(cs, /winget\.exe/);
});
