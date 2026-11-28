'use strict';

// Crash-safe file writes: write to a temp file in the same directory, then
// rename over the target, so readers never see a half-written file.
// The target's existing permission bits are kept (a chmod 600 secrets file
// stays 600); `mode` forces specific bits; new files default to 0o600 so
// nothing is ever more readable than intended.

const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const crypto = require('crypto');

const DEFAULT_MODE = 0o600;

function tempName(file) {
    return path.join(path.dirname(file), `.${path.basename(file)}.${crypto.randomBytes(6).toString('hex')}.tmp`);
}

function resolveModeSync(file, mode) {
    if (mode !== undefined) return mode;
    const st = fs.statSync(file, { throwIfNoEntry: false });
    return st ? st.mode & 0o777 : DEFAULT_MODE;
}

async function resolveMode(file, mode) {
    if (mode !== undefined) return mode;
    try {
        return (await fsp.stat(file)).mode & 0o777;
    } catch {
        return DEFAULT_MODE;
    }
}

function writeFileAtomicSync(file, data, { mode } = {}) {
    const tmp = tempName(file);
    const bits = resolveModeSync(file, mode);
    try {
        fs.writeFileSync(tmp, data, { mode: bits });
        fs.chmodSync(tmp, bits); // writeFileSync's mode is filtered by the umask
        fs.renameSync(tmp, file);
    } catch (e) {
        fs.rmSync(tmp, { force: true });
        throw e;
    }
}

function writeJsonAtomic(file, value, opts) {
    writeFileAtomicSync(file, JSON.stringify(value, null, 4) + '\n', opts);
    return true;
}

async function writeFileAtomic(file, data, { mode } = {}) {
    const tmp = tempName(file);
    const bits = await resolveMode(file, mode);
    try {
        await fsp.writeFile(tmp, data, { mode: bits });
        await fsp.chmod(tmp, bits);
        await fsp.rename(tmp, file);
    } catch (e) {
        await fsp.rm(tmp, { force: true });
        throw e;
    }
}

// Coalesces many save requests into one async write at most every `delayMs`.
// flush() writes immediately (used on shutdown).
function createDebouncedWriter(file, serialize, { delayMs = 1000, onError, mode } = {}) {
    let timer = null;
    let writing = null;
    let dirty = false;

    async function run() {
        timer = null;
        if (writing) {
            dirty = true;
            return;
        }
        dirty = false;
        writing = writeFileAtomic(file, serialize(), { mode })
            .catch((e) => onError && onError(e))
            .finally(() => {
                writing = null;
                if (dirty) schedule();
            });
        await writing;
    }

    function schedule() {
        if (!timer) {
            timer = setTimeout(run, delayMs);
            timer.unref();
        }
    }

    async function flush() {
        const pending = Boolean(timer) || dirty;
        if (timer) {
            clearTimeout(timer);
            timer = null;
        }
        if (writing) await writing;
        if (pending) await run();
    }

    return { schedule, flush };
}

module.exports = { writeFileAtomicSync, writeJsonAtomic, writeFileAtomic, createDebouncedWriter };
