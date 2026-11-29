'use strict';

// The update agents (installers/linux/update-agent.sh, installers/windows/
// update-agent.ps1) and how the installers set them up. They run with root
// or administrator rights, so the checks are about what they trust: only a
// tag matching the same pattern as src/update/releases.js, files in the data
// dir handled as the service user (Linux), the installer copied out of the
// code dir before it runs. The Linux agent also runs end to end in
// scripts/test-install.sh (CI: installer-e2e).

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { parseTag, TAG_RE } = require('../src/update/releases');

const ROOT = path.join(__dirname, '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8').replace(/^﻿/, '');
const sh = read('installers/linux/update-agent.sh');
const installSh = read('installers/linux/install.sh');
const pathUnit = read('installers/linux/dasiiproxy-update.path');
const svcUnit = read('installers/linux/dasiiproxy-update.service');
const ps = read('installers/windows/update-agent.ps1');
const installPs = read('installers/windows/install.ps1');

const TAGS = ['v3.5.0', 'v10.20.30', 'v3.5.0-beta.1', 'v3.5.0-rc1', 'v3.5', '3.5.0', 'v3.5.0;id', 'v3.5.0 ', 'v3.5.0-', 'v3.5.0-a b', 'v3.5.0-$(id)', 'v3.5.0\nv1', '-v3.5.0', 'v12345.0.0', 'main', ''];
const shPattern = /^TAG_RE='([^']+)'$/m.exec(sh)[1];
const psPattern = /^\$TagPattern = '([^']+)'$/m.exec(ps)[1];

test('agents accept exactly the tags the dashboard accepts', () => {
    // The shell and PowerShell patterns are the JS one, spelled out.
    assert.equal(shPattern, psPattern);
    for (const tag of TAGS) assert.equal(new RegExp(shPattern).test(tag), Boolean(parseTag(tag)), JSON.stringify(tag));
    assert.ok(TAG_RE.test('v3.5.0'));
});

const bash = spawnSync('bash', ['-c', 'echo ok'], { encoding: 'utf8' });
test('bash applies the agent pattern the same way', { skip: !(bash.status === 0 && bash.stdout.trim() === 'ok') && 'needs bash' }, () => {
    for (const tag of TAGS.filter((t) => !t.includes('\n'))) {
        const r = spawnSync('bash', ['-c', `TAG_RE='${shPattern}'; [[ "$1" =~ $TAG_RE ]]`, 'x', tag]);
        assert.equal(r.status === 0, Boolean(parseTag(tag)), JSON.stringify(tag));
    }
});

test('powershell applies the agent pattern the same way', { skip: process.platform !== 'win32' && 'needs Windows' }, () => {
    const list = TAGS.filter((t) => !t.includes('\n'));
    const script = `$p = '${psPattern}'; foreach ($t in @(${list.map((t) => `'${t.replace(/'/g, "''")}'`).join(',')})) { if ($t -cmatch $p) { '1' } else { '0' } }`;
    const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    const got = r.stdout.split(/\r?\n/).filter(Boolean);
    assert.deepEqual(got, list.map((t) => (parseTag(t) ? '1' : '0')));
});

test('linux agent: data dir files only as the service user, one run at a time, installer copied out', () => {
    // Every touch of the request and status files goes through run_as_svc.
    for (const line of sh.split('\n').filter((l) => /request\.json|status\.json/.test(l) && !l.trim().startsWith('#'))) {
        assert.match(line, /run_as_svc|REQ=|\$UPD_DIR\/status\.json"$/, line);
    }
    assert.match(sh, /run_as_svc rm -f -- "\$UPD_DIR\/request\.json"/);
    assert.match(sh, /flock -n 9/);
    assert.match(sh, /! test -L "\$1"/);
    assert.match(sh, /install -m 0700 -o root -g root "\$SRC" "\$INSTALLER"/);
    assert.match(sh, /DASIIPROXY_REF="\$TAG" DASIIPROXY_YES=1 bash "\$INSTALLER"/);
    // The tag is checked before anything uses it.
    assert.ok(sh.indexOf('=~ $TAG_RE') < sh.indexOf('DASIIPROXY_REF="$TAG"'));
    assert.doesNotMatch(sh, /\beval\b/);
});

test('linux units: path unit on the request file, the agent from outside the code dir', () => {
    assert.match(pathUnit, /^PathExists=\/var\/lib\/dasiiproxy\/update\/request\.json$/m);
    assert.match(pathUnit, /^Unit=dasiiproxy-update\.service$/m);
    assert.match(svcUnit, /^ExecStart=\/usr\/local\/libexec\/dasiiproxy\/update-agent$/m);
    assert.match(svcUnit, /^Type=oneshot$/m);
    assert.doesNotMatch(svcUnit, /\/opt\/dasiiproxy\/.*ExecStart|ExecStart=.*\/var\/lib/);
    assert.match(installSh, /^AGENT=\/usr\/local\/libexec\/dasiiproxy\/update-agent$/m);
    assert.match(installSh, /install -m 0755 -o root -g root "\$CODE_DIR\/installers\/linux\/update-agent\.sh" "\$AGENT"/);
    assert.match(installSh, /systemctl enable --quiet --now dasiiproxy-update\.path/);
    assert.match(installSh, /\\"kind\\":\\"linux-systemd\\"/);
    // agent.json is written by the service user, not by root.
    assert.match(installSh, /\| run_as_svc sh -c 'umask 077 && mkdir -p "\$1" && cat > "\$1\/agent\.json\.tmp"/);
    // Older tags kept the service unit in deploy/.
    assert.match(installSh, /UNIT_SRC="\$CODE_DIR\/deploy\/dasiiproxy\.service"/);
});

test('windows agent: request read once and removed, installer copied, tag checked first', () => {
    assert.match(ps, /\[ValidateSet\('ps1', 'exe'\)\]/);
    assert.match(ps, /ReparsePoint/);
    assert.match(ps, /Remove-Item -LiteralPath \$RequestFile -Force/);
    assert.ok(ps.indexOf('Remove-Item -LiteralPath $RequestFile') < ps.indexOf('-cnotmatch $TagPattern'));
    assert.ok(ps.indexOf('-cnotmatch $TagPattern') < ps.indexOf('$env:DASIIPROXY_REF = $tag'));
    assert.match(ps, /Global\\dasiiproxy-update/);
    assert.match(ps, /Copy-Item -LiteralPath \$src -Destination \$copy/);
    assert.match(ps, /https:\/\/codeload\.github\.com\/\$Repo\/zip\/refs\/tags\/\$tag/);
    assert.match(ps, /'\/yes'/);
    assert.doesNotMatch(ps, /Invoke-Expression|iex /);
    // Saved with a BOM: Windows PowerShell 5.1 reads the Turkish messages right.
    assert.equal(fs.readFileSync(path.join(ROOT, 'installers/windows/update-agent.ps1'))[0], 0xef);
});

test('install.ps1 registers the agent as the installing user, only when changed', () => {
    assert.match(installPs, /installers\\windows\\update-agent\.ps1/);
    assert.match(installPs, /-Kind ps1/);
    assert.match(installPs, /New-ScheduledTaskPrincipal -UserId \$identity\.Name -LogonType S4U -RunLevel Highest/);
    assert.match(installPs, /-MultipleInstances IgnoreNew/);
    assert.match(installPs, /if \(-not \$same\)/);
    assert.match(installPs, /"kind":"windows-ps1"/);
});

test('root stubs point old commands at the new installers', () => {
    assert.match(read('install.sh'), /exec bash "\$HERE\/installers\/linux\/install\.sh" "\$@"/);
    assert.match(read('install.ps1'), /installers\\windows\\install\.ps1/);
    assert.match(read('installers/docker/Dockerfile'), /DASIIPROXY_INSTALL_KIND=docker/);
});
