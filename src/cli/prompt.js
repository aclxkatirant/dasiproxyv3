'use strict';

// Terminal prompts shared by setup.js and bin/dasiiproxy.js.
// Works when stdin is a pipe (curl | bash): callers pass an input stream
// opened on /dev/tty, or use non-interactive flags/env instead.

const fs = require('fs');
const tty = require('tty');

// Returns a readable TTY stream even when process.stdin is a pipe.
function openTty() {
    if (process.stdin.isTTY) return process.stdin;
    if (process.platform === 'win32') return null;
    try {
        const fd = fs.openSync('/dev/tty', 'r');
        return new tty.ReadStream(fd);
    } catch {
        return null;
    }
}

function readLine(input, prompt, { hidden = false } = {}) {
    return new Promise((resolve, reject) => {
        process.stdout.write(prompt);
        if (!input) return reject(new Error('no terminal available'));
        let value = '';
        const raw = Boolean(input.isTTY && hidden);
        if (raw) input.setRawMode(true);
        input.setEncoding('utf8');
        input.resume();
        const finish = () => {
            if (raw) input.setRawMode(false);
            input.pause();
            input.off('data', onData);
            input.off('end', onEnd);
            if (hidden) process.stdout.write('\n');
        };
        const onEnd = () => {
            finish();
            resolve(value);
        };
        const onData = (chunk) => {
            for (const ch of chunk) {
                if (ch === '\r' || ch === '\n') {
                    finish();
                    return resolve(value);
                }
                if (ch === '\u0003') {
                    finish();
                    process.stdout.write('\n');
                    process.exit(130);
                }
                if (raw && (ch === '\u007f' || ch === '\b')) value = value.slice(0, -1);
                else value += ch;
            }
        };
        input.on('data', onData);
        input.on('end', onEnd);
    });
}

// Reads all of stdin (for --stdin flags) and returns the first line.
function readStdinLine() {
    return new Promise((resolve, reject) => {
        let buf = '';
        process.stdin.setEncoding('utf8');
        process.stdin.on('data', (d) => (buf += d));
        process.stdin.on('end', () => resolve(buf.split(/\r?\n/)[0]));
        process.stdin.on('error', reject);
    });
}

module.exports = { openTty, readLine, readStdinLine };
