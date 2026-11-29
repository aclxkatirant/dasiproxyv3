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
        const result = (rule, uri) => ({ ruleId: rule, message: { text: 't' }, locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 3 } } }] });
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
