'use strict';

// install.ps1 cannot run in CI (it needs an elevated session, PM2 and a
// service), so this guards the Windows Server fixes statically and, on
// Windows, checks that PowerShell parses the script.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const file = path.join(__dirname, '..', 'install.ps1');
const src = fs.readFileSync(file, 'utf8');
// Code lines only: the header comments mention the old paths on purpose.
const code = src
    .split('\n')
    .filter((l) => !l.trim().startsWith('#'))
    .join('\n');

test('install.ps1 puts the code under Program Files, not C:\\dasiiproxy', () => {
    assert.match(code, /\$CodeDir\s*=\s*Join-Path \$env:ProgramFiles 'dasiiproxy'/);
    assert.doesNotMatch(code, /\$CodeDir\s*=\s*'C:\\dasiiproxy'/);
});

test('install.ps1 never rewrites ACLs on the code dir', () => {
    assert.doesNotMatch(code, /icacls\s+\$CodeDir/);
});

test('install.ps1 grants ACLs by SID, never by account name', () => {
    for (const line of code.split('\n').filter((l) => /\bicacls\b/.test(l))) {
        assert.doesNotMatch(line, /env:USERNAME|\$env:USER/, line);
        for (const grant of line.match(/['"]\*?[^'"\s]*:\(OI\)\(CI\)\w+['"]/g) || []) {
            assert.match(grant, /^['"]\*(S-1-[\d-]+|\$\{userSid\})/, `not a SID grant: ${grant}`);
        }
    }
    assert.match(code, /WindowsIdentity\]::GetCurrent\(\)/);
});

test('install.ps1 runs every git command on the code dir with safe.directory', () => {
    for (const line of code.split('\n').filter((l) => /\bgit\b.*\$CodeDir/.test(l) && !/Invoke-Git/.test(l))) {
        assert.match(line, /-c'?,? \$SafeDir/, line);
    }
    assert.doesNotMatch(code, /Invoke-Checked git @\('-C'/);
});

test('install.ps1 refuses to run without elevation', () => {
    assert.match(code, /WindowsBuiltInRole\]::Administrator/);
});

test('install.ps1 migrates an old C:\\dasiiproxy install', () => {
    assert.match(code, /\$OldCodeDir\s*=\s*'C:\\dasiiproxy'/);
    assert.match(code, /if \(\$oldTrusted\) \{ \$stateDirs \+= \$OldCodeDir \}/);
    assert.match(code, /pm2 @\('delete', 'dasiiproxy'\)/);
});

test('install.ps1 only migrates from an administrator-owned C:\\dasiiproxy', () => {
    assert.match(code, /\$oldTrusted = Test-AdminOwned \$OldCodeDir \$userSid/);
    assert.match(code, /\$migrating = \(\$mode -eq 'install'\) -and \$oldTrusted -and/);
    // Copied, not moved: a moved file keeps its planted owner and ACL.
    assert.doesNotMatch(code, /Move-Item/);
});

test('Test-AdminOwned accepts only Administrators, SYSTEM and the installer', { skip: process.platform !== 'win32' }, () => {
    const fn = src.match(/^function Test-AdminOwned \{[\s\S]*?^\}/m);
    assert.ok(fn, 'Test-AdminOwned not found');
    const me = 'S-1-5-21-1-2-3-1001';
    const owners = { admins: 'S-1-5-32-544', system: 'S-1-5-18', me, other: 'S-1-5-21-1-2-3-1002', users: 'S-1-5-32-545' };
    const ps = [
        'Set-StrictMode -Version Latest',
        "$ErrorActionPreference = 'Stop'",
        '$script:owner = $null',
        // Stubs win over the cmdlets of the same name.
        'function Test-Path { $true }',
        'function Get-Acl { $o = [pscustomobject]@{ Sid = $script:owner }; $o | Add-Member ScriptMethod GetOwner { param($t) [pscustomobject]@{ Value = $this.Sid } }; $o }',
        fn[0],
        ...Object.entries(owners).map(([k, sid]) => `$script:owner = '${sid}'; '${k}=' + (Test-AdminOwned 'C:\\dasiiproxy' '${me}')`),
    ].join('\n');
    const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.deepEqual(r.stdout.trim().split(/\r?\n/), ['admins=True', 'system=True', 'me=True', 'other=False', 'users=False']);
});

test('install.ps1 reads PM2 entries only through Get-Pm2App', () => {
    assert.doesNotMatch(code, /pm2 jlist \| ConvertFrom-Json/);
    assert.match(code, /pm2 ping \*> \$null/);
});

// Runs Get-Pm2App from install.ps1 under StrictMode against a stub pm2 that
// prints the daemon banner first (as the first real `pm2 jlist` does, which
// the ping avoids) and then the given list.
test('Get-Pm2App finds the dasiiproxy entry in Windows PowerShell', { skip: process.platform !== 'win32' }, () => {
    const fn = src.match(/^function Get-Pm2App \{[\s\S]*?^\}/m);
    assert.ok(fn, 'Get-Pm2App not found');
    const entry = (name, p, status) => ({ name, pm2_env: { pm_exec_path: p, status } });
    const other = entry('other', 'C:\\apps\\other\\app.js', 'stopped');
    const ours = entry('dasiiproxy', 'C:\\Program Files\\dasiiproxy\\server.js', 'online');
    const cases = { empty: [], only: [ours], mixed: [other, ours], foreign: [other] };
    const dir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'pm2app-'));
    try {
        for (const [k, list] of Object.entries(cases)) fs.writeFileSync(path.join(dir, `${k}.json`), JSON.stringify(list));
        const ps = [
            'Set-StrictMode -Version Latest',
            "$ErrorActionPreference = 'Stop'",
            '$script:daemon = $false',
            '$script:list = $null',
            'function pm2 { if ($args[0] -eq "ping") { $script:daemon = $true } elseif ($args[0] -eq "jlist") { if (-not $script:daemon) { "PM2 banner" }; Get-Content -Raw $script:list } }',
            fn[0],
            ...Object.keys(cases).map(
                (k) =>
                    `$script:daemon = $false; $script:list = '${path.join(dir, `${k}.json`).replace(/'/g, "''")}'; $a = Get-Pm2App; ` +
                    `if ($a) { '${k}=' + $a.pm2_env.pm_exec_path + '|' + $a.pm2_env.status } else { '${k}=none' }`,
            ),
        ].join('\n');
        const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8' });
        assert.equal(r.status, 0, r.stdout + r.stderr);
        const out = r.stdout.trim().split(/\r?\n/);
        assert.deepEqual(out, [
            'empty=none',
            'only=C:\\Program Files\\dasiiproxy\\server.js|online',
            'mixed=C:\\Program Files\\dasiiproxy\\server.js|online',
            'foreign=none',
        ]);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('install.ps1 parses in Windows PowerShell',{ skip: process.platform !== 'win32' }, () => {
    const ps = `$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('${file.replace(/'/g, "''")}', [ref]$null, [ref]$e); if ($e) { $e | ForEach-Object { $_.ToString() }; exit 1 }`;
    const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stdout + r.stderr);
});
