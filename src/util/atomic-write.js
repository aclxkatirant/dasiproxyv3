'use strict';

// Crash-safe file writes: write to a temp file in the same directory, then
// rename over the target, so readers never see a half-written file.

const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const crypto = require('crypto');

function tempName(file) {
    return path.join(path.dirname(file), `.${path.basename(file)}.${crypto.randomBytes(6).toString('hex')}.tmp`);
}

function writeFileAtomicSync(file, data, { mode } = {}) {
    const tmp = tempName(file);
    fs.writeFileSync(tmp, data, mode ? { mode } : undefined);
    if (mode) fs.chmodSync(tmp, mode);
    fs.renameSync(tmp, file);
}

function writeJsonAtomic(file, value, opts) {
    writeFileAtomicSync(file, JSON.stringify(value, null, 4) + '\n', opts);
    return true;
}

async function writeFileAtomic(file, data, { mode } = {}) {
    const tmp = tempName(file);
    try {
        await fsp.writeFile(tmp, data, mode ? { mode } : undefined);
        if (mode) await fsp.chmod(tmp, mode);
        await fsp.rename(tmp, file);
    } catch (e) {
        await fsp.rm(tmp, { force: true });
        throw e;
    }
}

// Coalesces many save requests into one async write at most every `delayMs`.
// flush() writes immediately (used on shutdown).
function createDebouncedWriter(file, serialize, { delayMs = 1000, onError } = {}) {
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
        writing = writeFileAtomic(file, serialize())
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
        if (timer) {
            clearTimeout(timer);
            timer = null;
        }
        if (writing) await writing;
        await run();
    }

    return { schedule, flush };
}

module.exports = { writeFileAtomicSync, writeJsonAtomic, writeFileAtomic, createDebouncedWriter };
