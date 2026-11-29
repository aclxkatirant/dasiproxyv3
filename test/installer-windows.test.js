'use strict';

// The Windows installer (installer/windows): static checks everywhere, and a
// real build on Windows when the .NET Framework compiler is present. Running
// the exe needs elevation (requireAdministrator), so CI runs /extract in its
// own job (.github/workflows/ci.yml, installer-windows).

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const DIR = path.join(__dirname, '..', 'installer', 'windows');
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
    assert.match(cs, /if \(File\.Exists\(src\) && !File\.Exists\(dst\)\) File\.Move\(src, dst\);/);
});

test('installer: the payload leaves out secrets, runtime state, tests and git', () => {
    for (const f of ['secrets.json', 'config.json', 'vhosts.json', 'setup-token', 'workspaces.json']) assert.match(build, new RegExp(`'${f.replace('.', '\\.')}'`), f);
    for (const d of ['.git', 'test', 'node_modules', 'installer', 'logs']) assert.match(build, new RegExp(`'${d.replace('.', '\\.')}'`), d);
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
        for (const must of ['server.js', 'setup.js', 'config.example.json', 'dashboard.html', 'locales/tr.json', 'src/app.js']) assert.ok(entries.includes(must), `missing ${must}`);
        for (const e of entries) {
            assert.doesNotMatch(e, /^(test|\.git|installer|node_modules)\//, e);
            assert.notEqual(e, 'secrets.json');
            assert.notEqual(e, 'config.json');
        }
    } finally {
        fs.rmSync(out, { recursive: true, force: true });
    }
});
