'use strict';

// Fails the CodeQL job when the SARIF output holds findings that are not on
// the reviewed list in .github/codeql/accepted.json. An accepted entry names
// one rule in one file, the most results it may produce there and why it is
// accepted; one result more (a new flow in the same file) fails the job.
//   node scripts/codeql-gate.js <sarif-dir> [accepted.json]

const fs = require('fs');
const path = require('path');

function readFindings(dir) {
    const out = [];
    for (const f of fs.readdirSync(dir)) {
        if (!f.endsWith('.sarif')) continue;
        const sarif = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
        for (const run of sarif.runs || []) {
            for (const r of run.results || []) {
                const loc = r.locations && r.locations[0] && r.locations[0].physicalLocation;
                out.push({
                    ruleId: r.ruleId,
                    file: loc ? loc.artifactLocation.uri : '',
                    line: loc && loc.region ? loc.region.startLine : 0,
                    message: (r.message && r.message.text) || '',
                });
            }
        }
    }
    return out;
}

function validAccepted(list) {
    return (
        Array.isArray(list) &&
        list.every((a) => a && typeof a.ruleId === 'string' && typeof a.file === 'string' && Number.isInteger(a.max) && a.max >= 1 && typeof a.reason === 'string' && a.reason.length >= 20)
    );
}

// Returns { accepted: [...], rejected: [...] }.
function gate(findings, acceptedList) {
    if (!validAccepted(acceptedList)) throw new Error('accepted.json: every entry needs ruleId, file, max >= 1 and a reason');
    const used = new Map();
    const accepted = [];
    const rejected = [];
    for (const f of findings) {
        const entry = acceptedList.find((a) => a.ruleId === f.ruleId && a.file === f.file);
        const n = entry ? (used.get(entry) || 0) + 1 : 0;
        if (entry && n <= entry.max) {
            used.set(entry, n);
            accepted.push(f);
        } else rejected.push(f);
    }
    return { accepted, rejected };
}

function main(argv) {
    const dir = argv[0] || 'sarif';
    const acceptedFile = argv[1] || path.join(__dirname, '..', '.github', 'codeql', 'accepted.json');
    const { accepted, rejected } = gate(readFindings(dir), JSON.parse(fs.readFileSync(acceptedFile, 'utf8')));
    for (const f of accepted) console.log(`accepted ${f.ruleId}: ${f.file}:${f.line}`);
    for (const f of rejected) console.log(`FINDING ${f.ruleId}: ${f.file}:${f.line} ${f.message}`);
    if (rejected.length) {
        console.log(`${rejected.length} finding(s)`);
        return 1;
    }
    console.log('no new findings');
    return 0;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = { gate, readFindings, main };
