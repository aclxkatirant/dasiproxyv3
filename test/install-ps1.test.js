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
    assert.match(code, /foreach \(\$dir in \$CodeDir, \$OldCodeDir\)/);
    assert.match(code, /pm2 @\('delete', 'dasiiproxy'\)/);
});

test('install.ps1 parses in Windows PowerShell', { skip: process.platform !== 'win32' }, () => {
    const ps = `$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('${file.replace(/'/g, "''")}', [ref]$null, [ref]$e); if ($e) { $e | ForEach-Object { $_.ToString() }; exit 1 }`;
    const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stdout + r.stderr);
});
