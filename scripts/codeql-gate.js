'use strict';

// Fails the CodeQL job when the SARIF output holds findings that are not on
// the reviewed list in .github/codeql/accepted.json. An accepted entry names
// one rule in one file, the most results it may produce there and why it is
// accepted; one result more (a new flow in the same file) fails the job. An
// optional `message` must be part of the result's message, so another kind of
// flow of the same rule in that file is not taken for the reviewed one.
// The gate fails closed: no SARIF file, a file without runs, or an accepted
// entry that no longer matches anything (prune it) fail the job too.
// On pull requests CodeQL runs diff-informed (results only in changed
// lines), so an untouched accepted flow looks stale there; --pr reports
// stale entries without failing. Pushes to main still fail on them.
//   node scripts/codeql-gate.js [--pr] <sarif-dir> [accepted.json]

const fs = require('fs');
const path = require('path');

function readFindings(dir) {
    const out = [];
    let files = 0;
    for (const f of fs.readdirSync(dir)) {
        if (!f.endsWith('.sarif')) continue;
        const sarif = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
        if (!sarif || !Array.isArray(sarif.runs) || !sarif.runs.length) throw new Error(`${f}: no runs; was the analysis empty?`);
        files++;
        for (const run of sarif.runs) {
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
    if (!files) throw new Error(`no .sarif file in ${dir}`);
    return out;
}

function validAccepted(list) {
    return (
        Array.isArray(list) &&
        list.every((a) => a && typeof a.ruleId === 'string' && typeof a.file === 'string' && a.file.length > 0 && (a.message === undefined || (typeof a.message === 'string' && a.message.length > 0)) && Number.isInteger(a.max) && a.max >= 1 && typeof a.reason === 'string' && a.reason.length >= 20)
    );
}

// Returns { accepted: [...], rejected: [...], stale: [entries that matched nothing] }.
function gate(findings, acceptedList) {
    if (!validAccepted(acceptedList)) throw new Error('accepted.json: every entry needs ruleId, file, max >= 1 and a reason');
    const used = new Map();
    const accepted = [];
    const rejected = [];
    for (const f of findings) {
        const entry = acceptedList.find((a) => a.ruleId === f.ruleId && a.file === f.file && (a.message === undefined || f.message.includes(a.message)));
        const n = entry ? (used.get(entry) || 0) + 1 : 0;
        if (entry && n <= entry.max) {
            used.set(entry, n);
            accepted.push(f);
        } else rejected.push(f);
    }
    return { accepted, rejected, stale: acceptedList.filter((a) => !used.has(a)) };
}

function main(argv) {
    const pr = argv.includes('--pr');
    const args = argv.filter((a) => a !== '--pr');
    const dir = args[0] || 'sarif';
    const acceptedFile = args[1] || path.join(__dirname, '..', '.github', 'codeql', 'accepted.json');
    const { accepted, rejected, stale } = gate(readFindings(dir), JSON.parse(fs.readFileSync(acceptedFile, 'utf8')));
    for (const f of accepted) console.log(`accepted ${f.ruleId}: ${f.file}:${f.line}`);
    for (const f of rejected) console.log(`FINDING ${f.ruleId}: ${f.file}:${f.line} ${f.message}`);
    for (const a of stale) console.log(`${pr ? 'note: unmatched' : 'STALE'} accepted entry ${a.ruleId}: ${a.file} matches nothing${pr ? ' in this diff' : '; remove it from accepted.json'}`);
    const staleFails = pr ? 0 : stale.length;
    if (rejected.length || staleFails) {
        console.log(`${rejected.length} finding(s), ${staleFails} stale entr${staleFails === 1 ? 'y' : 'ies'}`);
        return 1;
    }
    console.log('no new findings');
    return 0;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = { gate, readFindings, main };
