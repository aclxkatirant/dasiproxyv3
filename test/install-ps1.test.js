'use strict';

// install.ps1 cannot run in CI (it needs an elevated session, PM2 and a
// service), so this guards the Windows Server fixes statically and, on
// Windows, checks that PowerShell parses the script.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

// Windows PowerShell 5.1 started from PowerShell 7 (as on the CI runners)
// inherits PS 7's PSModulePath and fails to autoload its own modules
// (Get-Acl: CouldNotAutoloadMatchingModule). Without the variable it
// rebuilds its default path.
const winPsEnv = () => Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath'));

const file = path.join(__dirname, '..', 'installers', 'windows', 'install.ps1');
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

test('install.ps1 only migrates from a C:\\dasiiproxy that only administrators can write', () => {
    assert.match(code, /\$oldTrusted = Test-AdminOnly \$OldCodeDir \$userSid/);
    assert.match(code, /\$migrating = \(\$mode -eq 'install'\) -and \$oldTrusted -and/);
    // Each file is checked again right before it is copied.
    assert.match(code, /\(\$dir -eq \$OldCodeDir\) -and -not \(Test-AdminOnly \$src \$userSid\)/);
    // Copied, not moved: a moved file keeps its planted owner and ACL.
    assert.doesNotMatch(code, /Move-Item/);
});

const adminOnlyFn = () => {
    const fn = src.match(/^function Test-AdminOnly \{[\s\S]*?^\}/m);
    assert.ok(fn, 'Test-AdminOnly not found');
    return fn[0];
};
const runPs = (lines) => {
    const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', lines.join('\n')], { encoding: 'utf8', env: winPsEnv() });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    return r.stdout.trim().split(/\r?\n/);
};

test('Test-AdminOnly accepts only Administrators, SYSTEM and the installer as owner', { skip: process.platform !== 'win32' }, () => {
    const me = 'S-1-5-21-1-2-3-1001';
    const owners = { admins: 'S-1-5-32-544', system: 'S-1-5-18', me, other: 'S-1-5-21-1-2-3-1002', users: 'S-1-5-32-545' };
    const out = runPs([
        'Set-StrictMode -Version Latest',
        "$ErrorActionPreference = 'Stop'",
        '$script:owner = $null',
        // Stubs win over the cmdlets of the same name (another owner cannot be set without privileges).
        'function Test-Path { $true }',
        'function Get-Item { [pscustomobject]@{ Attributes = [IO.FileAttributes]::Directory } }',
        'function Get-Acl { $o = [pscustomobject]@{ Sid = $script:owner }; $o | Add-Member ScriptMethod GetOwner { param($t) [pscustomobject]@{ Value = $this.Sid } }; $o | Add-Member ScriptMethod GetAccessRules { param($a, $b, $c) @() }; $o }',
        adminOnlyFn(),
        ...Object.entries(owners).map(([k, sid]) => `$script:owner = '${sid}'; '${k}=' + (Test-AdminOnly 'C:\\dasiiproxy' '${me}')`),
    ]);
    assert.deepEqual(out, ['admins=True', 'system=True', 'me=True', 'other=False', 'users=False']);
});

// Real folders and ACLs (no elevation needed: the test owns what it creates).
test('Test-AdminOnly rejects writable folders, writable files and junctions', { skip: process.platform !== 'win32' }, () => {
    const base = fs.mkdtempSync(path.join(require('os').tmpdir(), 'adminonly-'));
    try {
        const out = runPs([
            "$ErrorActionPreference = 'Stop'",
            adminOnlyFn(),
            `$base = '${base.replace(/'/g, "''")}'`,
            '$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value',
            // Hardened like the old installer left C:\\dasiiproxy.
            "$d = Join-Path $base 'old'; New-Item -ItemType Directory $d | Out-Null",
            "icacls $d /inheritance:r /grant:r \"*${me}:(OI)(CI)F\" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null",
            "$f = Join-Path $d 'config.json'; Set-Content $f '{}'",
            "'dir=' + (Test-AdminOnly $d $me)",
            "'file=' + (Test-AdminOnly $f $me)",
            // A planted-writable file inside a hardened folder.
            "$w = Join-Path $d 'secrets.json'; Set-Content $w '{}'; icacls $w /grant '*S-1-1-0:(W)' | Out-Null",
            "'worldfile=' + (Test-AdminOnly $w $me)",
            // Authenticated Users Modify, as a folder made under C:\\ inherits.
            "$m = Join-Path $base 'modify'; New-Item -ItemType Directory $m | Out-Null; icacls $m /grant '*S-1-5-11:(OI)(CI)M' | Out-Null",
            "'authdir=' + (Test-AdminOnly $m $me)",
            "$mf = Join-Path $m 'config.json'; Set-Content $mf '{}'",
            "'authfile=' + (Test-AdminOnly $mf $me)",
            // Inherit-only entries do not make the folder itself writable.
            "$io = Join-Path $base 'inheritonly'; New-Item -ItemType Directory $io | Out-Null",
            "icacls $io /inheritance:r /grant:r \"*${me}:(OI)(CI)F\" '*S-1-1-0:(OI)(CI)(IO)W' | Out-Null",
            "'inheritonly=' + (Test-AdminOnly $io $me)",
            "$j = Join-Path $base 'junction'; New-Item -ItemType Junction -Path $j -Target $d | Out-Null",
            "'junction=' + (Test-AdminOnly $j $me)",
            "'missing=' + (Test-AdminOnly (Join-Path $base 'nope') $me)",
        ]);
        assert.deepEqual(out, [
            'dir=True',
            'file=True',
            'worldfile=False',
            'authdir=False',
            'authfile=False',
            'inheritonly=True',
            'junction=False',
            'missing=False',
        ]);
    } finally {
        fs.rmSync(base, { recursive: true, force: true });
    }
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
        const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8', env: winPsEnv() });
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

// The CI failure this guards: PowerShell 7's PSModulePath in a Windows
// PowerShell child made Get-Acl fail to autoload.
const ps7Path = () => {
    if (process.platform !== 'win32') return null;
    const r = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-Command', '$env:PSModulePath'], { encoding: 'utf8' });
    return r.status === 0 ? r.stdout.trim() : null;
};
const inheritedPs7Path = ps7Path();
test('install.ps1 loads its modules when Windows PowerShell inherits PS 7 paths', { skip: !inheritedPs7Path && 'needs Windows with pwsh' }, () => {
    const fix = src.match(/^if \(\$PSVersionTable\.PSEdition -eq 'Desktop'\) \{[\s\S]*?^\}/m);
    assert.ok(fix, 'PSModulePath fix not found');
    // Exactly what a Windows PowerShell child of pwsh gets.
    const env = { ...winPsEnv(), PSModulePath: inheritedPs7Path };
    const ps = ["$ErrorActionPreference = 'Stop'", fix[0], "Get-Acl -LiteralPath $env:SystemRoot | Out-Null; Get-Command Compress-Archive | Out-Null; 'ok'"].join('\n');
    const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8', env });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.equal(r.stdout.trim(), 'ok');
});

test('install.ps1 parses in Windows PowerShell',{ skip: process.platform !== 'win32' }, () => {
    const ps = `$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('${file.replace(/'/g, "''")}', [ref]$null, [ref]$e); if ($e) { $e | ForEach-Object { $_.ToString() }; exit 1 }`;
    const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8', env: winPsEnv() });
    assert.equal(r.status, 0, r.stdout + r.stderr);
});

// Protect-Dir in the situations it meets. The owner change needs elevation;
// here the test's own account owns the folders, which Test-AdminOnly accepts
// as the installing user.
test('Protect-Dir: refuses pre-created or linked dirs, repairs a 3.2.2 data dir, creates a new one', { skip: process.platform !== 'win32' }, () => {
    const pick = (name) => {
        const m = src.match(new RegExp(String.raw`^function ${name}[\s\S]*?^\}`, 'm'));
        assert.ok(m, `${name} not found`);
        return m[0];
    };
    const base = fs.mkdtempSync(path.join(require('os').tmpdir(), 'protect-'));
    const q = (p) => `'${p.replace(/'/g, "''")}'`;
    const run = (lines) => {
        const ps = [
            "$ErrorActionPreference = 'Stop'",
            'function Fail($msg) { "FAIL"; exit 3 }',
            '$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value',
            pick('Test-AdminOnly'),
            pick('Test-TreeAdminOnly'),
            pick('New-AdminDir'),
            pick('Protect-Dir'),
            // A dir hardened like install.ps1 leaves it (Administrators, SYSTEM, the user).
            'function New-Hardened($d) { New-Item -ItemType Directory $d | Out-Null; icacls $d /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*${userSid}:(OI)(CI)F" | Out-Null }',
            ...lines,
        ].join('\n');
        const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8', env: winPsEnv() });
        // stdout only: without elevation icacls /setowner reports errors on stderr.
        return { status: r.status, out: r.stdout.trim(), err: r.stderr };
    };
    try {
        // Someone created it first and opened it to Everyone: refused, contents untouched.
        const squat = path.join(base, 'squat');
        let r = run([`$d = ${q(squat)}`, 'New-Item -ItemType Directory $d | Out-Null', "icacls $d /grant '*S-1-1-0:(OI)(CI)M' | Out-Null", "Set-Content (Join-Path $d 'config.json') '{}'", 'Protect-Dir $d', "'done'"]);
        assert.deepEqual([r.status, r.out], [3, 'FAIL'], r.out);
        // A 3.2.2 data dir: admin-only, but its files were left with an empty ACL; repaired.
        const old = path.join(base, 'old');
        r = run([
            `$d = ${q(old)}`,
            'New-Hardened $d',
            "$f = Join-Path $d 'secrets.json'; Set-Content $f '{}'",
            'icacls $d /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*${userSid}:(OI)(CI)F" /T /C /Q | Out-Null',
            "'broken=' + @((Get-Acl $f).Access).Count",
            'Protect-Dir $d',
            "'fixed=' + @((Get-Acl $f).Access).Count + ' read=' + (Get-Content -Raw $f).Trim() + ' safe=' + (Test-AdminOnly $d $userSid)",
        ]);
        assert.equal(r.status, 0, r.out + r.err);
        assert.deepEqual(r.out.split(/\r?\n/), ['broken=0', 'fixed=3 read={} safe=True']);
        // A new dir is created and secured.
        r = run([`$d = ${q(path.join(base, 'fresh'))}`, 'Protect-Dir $d', "'safe=' + (Test-AdminOnly $d $userSid)"]);
        assert.deepEqual([r.status, r.out], [0, 'safe=True'], r.out);
        // An admin-only dir with one file inside that others can write: refused (whole tree checked).
        r = run([`$d = ${q(path.join(base, 'planted'))}`, 'New-Hardened $d', "$p = Join-Path $d 'plugins'; New-Item -ItemType Directory $p | Out-Null; $f = Join-Path $p 'evil.js'; Set-Content $f '1'; icacls $f /grant '*S-1-1-0:(M)' | Out-Null", 'Protect-Dir $d', "'done'"]);
        assert.deepEqual([r.status, r.out], [3, 'FAIL'], r.out);
        // A junction inside an admin-only dir, or the dir itself a junction: refused.
        r = run([`$d = ${q(path.join(base, 'linked'))}`, 'New-Hardened $d', `New-Item -ItemType Junction -Path (Join-Path $d 'plugins') -Target ${q(squat)} | Out-Null`, 'Protect-Dir $d', "'done'"]);
        assert.deepEqual([r.status, r.out], [3, 'FAIL'], r.out);
        r = run([`$j = ${q(path.join(base, 'link'))}`, `New-Item -ItemType Junction -Path $j -Target ${q(old)} | Out-Null`, 'Protect-Dir $j', "'done'"]);
        assert.deepEqual([r.status, r.out], [3, 'FAIL'], r.out);
    } finally {
        fs.rmSync(base, { recursive: true, force: true });
    }
});

// icacls /inheritance:r with /T empties the ACL of every existing file (an
// (OI)(CI) grant does not apply to a file); 3.2.2 shipped that.
test('no icacls call combines /inheritance:r with /T', () => {
    const cs = fs.readFileSync(path.join(__dirname, '..', 'installers', 'windows', 'exe', 'Installer.cs'), 'utf8');
    for (const line of [...code.split('\n'), ...cs.split('\n')].filter((l) => /icacls/i.test(l) && /\/inheritance:r/.test(l))) {
        assert.doesNotMatch(line, /\/T\b/, line.trim());
    }
});
