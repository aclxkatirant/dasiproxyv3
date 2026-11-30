'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { gate, readFindings, main } = require('../scripts/codeql-gate');

const ACCEPTED = [{ ruleId: 'js/remote-property-injection', file: 'src/proxy/forward.js', max: 1, reason: 'reviewed: header names go through a Map' }];
const f = (ruleId, file, line = 1) => ({ ruleId, file, line, message: 'm' });

test('codeql gate: an accepted finding passes, anything else fails', () => {
    const r = gate([f('js/remote-property-injection', 'src/proxy/forward.js'), f('js/xss', 'src/admin/http.js')], ACCEPTED);
    assert.equal(r.accepted.length, 1);
    assert.deepEqual(
        r.rejected.map((x) => x.ruleId),
        ['js/xss']
    );
});

test('codeql gate: the same rule in another file is not accepted', () => {
    assert.equal(gate([f('js/remote-property-injection', 'src/proxy/waf.js')], ACCEPTED).rejected.length, 1);
});

test('codeql gate: more results than max in the accepted file fail', () => {
    const r = gate([f('js/remote-property-injection', 'src/proxy/forward.js', 80), f('js/remote-property-injection', 'src/proxy/forward.js', 230)], ACCEPTED);
    assert.equal(r.accepted.length, 1);
    assert.equal(r.rejected.length, 1);
});

test('codeql gate: entries without max or reason are refused', () => {
    assert.throws(() => gate([], [{ ruleId: 'x', file: 'y' }]));
    assert.throws(() => gate([], [{ ruleId: 'x', file: 'y', max: 1, reason: 'short' }]));
});

test('codeql gate: reads SARIF files and returns the exit code; the repo list is valid', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sarif-'));
    try {
        const result = (rule, uri) => ({ ruleId: rule, message: { text: 'A header name depends on a [user-provided value](1).' }, locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 3 } } }] });
        fs.writeFileSync(path.join(dir, 'javascript.sarif'), JSON.stringify({ runs: [{ results: [result('js/remote-property-injection', 'src/proxy/forward.js')] }] }));
        assert.equal(readFindings(dir).length, 1);
        const log = console.log;
        console.log = () => {};
        try {
            assert.equal(main([dir]), 0);
            fs.writeFileSync(path.join(dir, 'b.sarif'), JSON.stringify({ runs: [{ results: [result('js/sql-injection', 'src/x.js')] }] }));
            assert.equal(main([dir]), 1);
        } finally {
            console.log = log;
        }
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('codeql gate: fails closed on missing or empty analysis output', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sarif-'));
    try {
        assert.throws(() => readFindings(dir), /no .sarif file/);
        fs.writeFileSync(path.join(dir, 'renamed.json'), '{}');
        assert.throws(() => readFindings(dir), /no .sarif file/);
        fs.writeFileSync(path.join(dir, 'javascript.sarif'), '{}');
        assert.throws(() => readFindings(dir), /no runs/);
        fs.writeFileSync(path.join(dir, 'javascript.sarif'), JSON.stringify({ runs: [] }));
        assert.throws(() => readFindings(dir), /no runs/);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('codeql gate: a message filter keeps other flows of the rule out; stale entries are reported', () => {
    const list = [{ ...ACCEPTED[0], message: 'A header name depends on' }];
    const flow = (message) => ({ ruleId: 'js/remote-property-injection', file: 'src/proxy/forward.js', line: 1, message });
    assert.equal(gate([flow('A header name depends on a user value.')], list).accepted.length, 1);
    const other = gate([flow('A property name depends on a user value.')], list);
    assert.deepEqual([other.accepted.length, other.rejected.length, other.stale.length], [0, 1, 1]);
    assert.equal(gate([], ACCEPTED).stale.length, 1);
    assert.throws(() => gate([], [{ ...ACCEPTED[0], file: '' }]));
    assert.throws(() => gate([], [{ ...ACCEPTED[0], message: '' }]));
});

test('codeql gate: main fails when an accepted entry matches nothing', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sarif-'));
    const log = console.log;
    console.log = () => {};
    try {
        fs.writeFileSync(path.join(dir, 'javascript.sarif'), JSON.stringify({ runs: [{ results: [] }] }));
        assert.equal(main([dir]), 1);
        // Pull requests are diff-informed: an unmatched entry is only noted.
        assert.equal(main(['--pr', dir]), 0);
        fs.writeFileSync(path.join(dir, 'javascript.sarif'), JSON.stringify({ runs: [{ results: [{ ruleId: 'js/x', locations: [], message: { text: 'x' } }] }] }));
        assert.equal(main(['--pr', dir]), 1);
    } finally {
        console.log = log;
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('CODEOWNERS covers the CI workflows and the CodeQL gate', () => {
    const owners = fs.readFileSync(path.join(__dirname, '..', '.github', 'CODEOWNERS'), 'utf8');
    const lines = owners.split('\n').filter((l) => l.trim() && !l.startsWith('#'));
    for (const p of ['/.github/', '/scripts/codeql-gate.js']) assert.ok(lines.some((l) => l.split(/\s+/)[0] === p && /\s@\w/.test(l)), p);
});
