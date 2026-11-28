#!/usr/bin/env node
'use strict';

// dasiiproxy command line. User-facing output is Turkish (locales/tr.json).
//   dasiiproxy set-password      prompt (hidden) and store a scrypt hash
//   dasiiproxy set-password --stdin   read the password from stdin (scripts)
//   dasiiproxy gen-key           create a new dpsession API key (shown once)
// Data directory: DASIIPROXY_DATA_DIR or the install directory.

const path = require('path');
const { t } = require('../src/i18n');
const { createSettings } = require('../src/config/settings');
const { hashPassword, hashPasswordSync, passwordProblem } = require('../src/admin/password');
const { generateApiKey } = require('../src/sessions/api');

const dataDir = process.env.DASIIPROXY_DATA_DIR || path.join(__dirname, '..');

function out(s) {
    process.stdout.write(`${s}\n`);
}

// Reads one line without echoing it when attached to a terminal.
function readHidden(prompt) {
    return new Promise((resolve, reject) => {
        const stdin = process.stdin;
        process.stdout.write(prompt);
        if (!stdin.isTTY) {
            let buf = '';
            stdin.setEncoding('utf8');
            stdin.on('data', (d) => (buf += d));
            stdin.on('end', () => resolve(buf.split(/\r?\n/)[0]));
            stdin.on('error', reject);
            return;
        }
        let value = '';
        stdin.setRawMode(true);
        stdin.resume();
        stdin.setEncoding('utf8');
        const onData = (chunk) => {
            for (const ch of chunk) {
                if (ch === '\r' || ch === '\n') {
                    stdin.setRawMode(false);
                    stdin.pause();
                    stdin.off('data', onData);
                    process.stdout.write('\n');
                    return resolve(value);
                }
                if (ch === '\u0003') {
                    stdin.setRawMode(false);
                    process.stdout.write('\n');
                    process.exit(130);
                }
                if (ch === '\u007f' || ch === '\b') value = value.slice(0, -1);
                else value += ch;
            }
        };
        stdin.on('data', onData);
    });
}

async function setPassword(args) {
    const fromStdin = args.includes('--stdin');
    const first = await readHidden(fromStdin ? '' : t('cli.passwordPrompt'));
    if (!fromStdin) {
        const second = await readHidden(t('cli.passwordConfirm'));
        if (first !== second) {
            out(t('cli.passwordMismatch'));
            return 1;
        }
    }
    const problem = passwordProblem(first);
    if (problem) {
        out(t('cli.passwordWeak', { reason: t(problem) }));
        return 1;
    }
    const settings = createSettings({ dataDir, hashLegacyPassword: hashPasswordSync });
    settings.load();
    settings.setSecret('dashboardPasswordHash', await hashPassword(first));
    out(t('cli.passwordSaved'));
    return 0;
}

function genKey() {
    const settings = createSettings({ dataDir, hashLegacyPassword: hashPasswordSync });
    settings.load();
    const key = generateApiKey();
    settings.setSecret('dpSessionApiKey', key);
    out(t('cli.keyGenerated', { key }));
    return 0;
}

async function main(argv) {
    const [cmd, ...args] = argv;
    if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
        out(t('cli.usage'));
        return cmd ? 0 : 1;
    }
    if (cmd === 'set-password') return setPassword(args);
    if (cmd === 'gen-key') return genKey();
    out(t('cli.unknownCommand', { cmd }));
    out(t('cli.usage'));
    return 1;
}

if (require.main === module) {
    main(process.argv.slice(2)).then(
        (code) => process.exit(code),
        (err) => {
            process.stderr.write(`${err.message}\n`);
            process.exit(1);
        }
    );
}

module.exports = { main };
