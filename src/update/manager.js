'use strict';

// Version updates from the dashboard page.
//
// The service never changes its own code: on Linux the code dir is
// root-owned and read-only for it, on Windows it sits in Program Files. A
// small update agent that the installer sets up with the needed rights
// (systemd path unit as root on Linux, a scheduled task on Windows) does the
// work. The two sides only talk through files in <data>/update/:
//
//   agent.json     written by the installer: which agent is installed
//   request.json   written here: { id, tag, requestedAt, by, reason }; the
//                  agent removes it when it picks it up
//   status.json    written by the agent: { id, tag, from, state, startedAt,
//                  finishedAt, message, log[] }
//   prefs.json     the page's switches: { check, auto }
//   releases.json  the last list fetched from GitHub
//
// The agent runs the same installer an admin would run by hand
// (installers/linux/install.sh, installers/windows/install.ps1 or the exe
// build), with the tag pinned: backup first, rollback when the new version
// does not start. Docker and hand-run installs have no agent; they only see
// that a new release exists.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { writeJsonAtomic } = require('../util/atomic-write');
const releases = require('./releases');

// Kinds an agent may report, and the ones that can install.
const KINDS = ['linux-systemd', 'windows-ps1', 'windows-exe', 'docker', 'manual'];
const AGENT_KINDS = new Set(['linux-systemd', 'windows-ps1', 'windows-exe']);
// The first version that ships the agent and this page: going below it
// would leave the dashboard without a way back.
const MIN_TARGET = '3.5.0';
const STATES = new Set(['running', 'done', 'failed', 'rolledBack']);
const CHECK_EVERY_MS = 6 * 60 * 60 * 1000;
const FIRST_CHECK_MS = 2 * 60 * 1000;
const MANUAL_CHECK_GAP_MS = 30 * 1000;
// A request no agent picked up, or a run that never finished, stops
// blocking new requests after these.
const QUEUE_STALE_MS = 10 * 60 * 1000;
const RUN_STALE_MS = 45 * 60 * 1000;
const DEFAULT_PREFS = { check: true, auto: false };

class UpdateError extends Error {
    constructor(code, status = 400) {
        super(code);
        this.code = code;
        this.status = status;
    }
}

// The file is opened once (O_NOFOLLOW where the platform has it, and
// O_NONBLOCK so a FIFO cannot hang the event loop) and the checks run on
// that descriptor, so it cannot be swapped for a symlink or a huge file
// between the check and the read.
const MAX_JSON = 256 * 1024;
// 30 releases with up to 20 kB of notes each, JSON-escaped.
const MAX_RELEASES_JSON = 2 * 1024 * 1024;
const NOFOLLOW = fs.constants.O_NOFOLLOW || 0;
const NONBLOCK = fs.constants.O_NONBLOCK || 0;
function readJson(file, max = MAX_JSON) {
    let fd;
    try {
        if (!NOFOLLOW && fs.lstatSync(file).isSymbolicLink()) return null;
        fd = fs.openSync(file, fs.constants.O_RDONLY | NOFOLLOW | NONBLOCK);
        const st = fs.fstatSync(fd);
        if (!st.isFile() || st.size > max) return null;
        const buf = Buffer.alloc(st.size);
        const n = fs.readSync(fd, buf, 0, st.size, 0);
        return JSON.parse(buf.toString('utf8', 0, n).replace(/^﻿/, ''));
    } catch {
        return null;
    } finally {
        if (fd !== undefined) fs.closeSync(fd);
    }
}

const str = (v, max) => (typeof v === 'string' ? v.slice(0, max) : '');
const time = (v) => (typeof v === 'string' && Number.isFinite(Date.parse(v)) ? v.slice(0, 40) : null);

function createUpdater({ dataDir, version, env = process.env, log, fetchImpl, now = () => Date.now(), repo } = {}) {
    const dir = path.join(dataDir, 'update');
    const file = (name) => path.join(dir, name);
    const source = repo || env.DASIIPROXY_UPDATE_REPO || releases.DEFAULT_REPO;
    let cache = readJson(file('releases.json'), MAX_RELEASES_JSON) || {};
    let lastCheckStarted = 0;
    let checking = null;
    let timer = null;
    let firstTimer = null;

    function ensureDir() {
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    function prefs() {
        const p = readJson(file('prefs.json')) || {};
        return { check: typeof p.check === 'boolean' ? p.check : DEFAULT_PREFS.check, auto: typeof p.auto === 'boolean' ? p.auto : DEFAULT_PREFS.auto };
    }

    function agent() {
        const a = readJson(file('agent.json'));
        if (!a || !AGENT_KINDS.has(a.kind)) return null;
        return { kind: a.kind, installedAt: time(a.installedAt) };
    }

    // How this copy was installed: the agent's word, else Docker (the image
    // sets DASIIPROXY_INSTALL_KIND), else run by hand.
    function kind() {
        const a = agent();
        if (a) return a.kind;
        return env.DASIIPROXY_INSTALL_KIND === 'docker' ? 'docker' : 'manual';
    }

    function readStatus() {
        const s = readJson(file('status.json'));
        if (!s || !STATES.has(s.state) || !releases.parseTag(s.tag)) return null;
        return {
            id: str(s.id, 40),
            tag: s.tag,
            from: str(s.from, 40),
            state: s.state,
            startedAt: time(s.startedAt),
            finishedAt: time(s.finishedAt),
            message: str(s.message, 500),
            log: Array.isArray(s.log) ? s.log.filter((l) => typeof l === 'string').slice(-60).map((l) => l.slice(0, 500)) : [],
        };
    }

    function readRequest() {
        const r = readJson(file('request.json'));
        if (!r || !releases.parseTag(r.tag)) return null;
        return { id: str(r.id, 40), tag: r.tag, requestedAt: time(r.requestedAt), by: str(r.by, 80), reason: r.reason === 'auto' ? 'auto' : 'manual' };
    }

    // The job the page shows: a queued request, else the agent's last run.
    function job() {
        const req = readRequest();
        if (req) {
            const age = now() - Date.parse(req.requestedAt || 0);
            return { ...req, state: age > QUEUE_STALE_MS ? 'stalled' : 'queued' };
        }
        const s = readStatus();
        if (!s) return null;
        if (s.state === 'running' && now() - Date.parse(s.startedAt || 0) > RUN_STALE_MS) return { ...s, state: 'stalled' };
        // A run that finished while this process was replaced: the version
        // now running says whether it took.
        return s;
    }

    const busy = (j) => Boolean(j && (j.state === 'queued' || j.state === 'running'));
    const list = () => (Array.isArray(cache.releases) ? cache.releases : []);
    const stableNewer = () => list().filter((r) => !r.prerelease && releases.compare(r.tag, version) > 0);

    function status() {
        const j = job();
        const k = kind();
        const newer = stableNewer();
        return {
            current: version,
            currentTag: `v${version}`,
            repo: source,
            kind: k,
            agent: agent(),
            canInstall: AGENT_KINDS.has(k),
            minTarget: `v${MIN_TARGET}`,
            prefs: prefs(),
            checkedAt: time(cache.checkedAt),
            checkError: str(cache.error, 80) || null,
            latest: newer.length ? newer[0].tag : null,
            updateAvailable: newer.length > 0,
            releases: list().map((r) => ({ ...r, current: releases.compare(r.tag, version) === 0, installable: releases.compare(r.tag, MIN_TARGET) >= 0 && releases.compare(r.tag, version) !== 0 })),
            job: j,
            busy: busy(j),
        };
    }

    async function check({ force = false } = {}) {
        if (checking) return checking;
        if (!force && now() - lastCheckStarted < MANUAL_CHECK_GAP_MS) return status();
        lastCheckStarted = now();
        checking = (async () => {
            try {
                const found = await releases.fetchReleases({ repo: source, fetchImpl });
                cache = { checkedAt: new Date(now()).toISOString(), releases: found, error: null };
            } catch (e) {
                cache = { ...cache, checkedAt: new Date(now()).toISOString(), error: e.code === 'update.http' ? `http.${e.status}` : e.code || 'network' };
                if (log) log.warn('[UPDATE] release check failed:', cache.error);
            }
            try {
                ensureDir();
                writeJsonAtomic(file('releases.json'), cache);
            } catch (e) {
                if (log) log.error('[UPDATE] releases.json could not be written:', e.message);
            }
            return status();
        })();
        try {
            return await checking;
        } finally {
            checking = null;
        }
    }

    // Queues an install of `tag` for the agent.
    function request(tag, { by = 'admin', reason = 'manual' } = {}) {
        if (!releases.parseTag(tag)) throw new UpdateError('update.badTag');
        if (!AGENT_KINDS.has(kind())) throw new UpdateError('update.noAgent', 409);
        if (!list().some((r) => r.tag === tag)) throw new UpdateError('update.unknownTag', 404);
        if (releases.compare(tag, MIN_TARGET) < 0) throw new UpdateError('update.tooOld');
        if (releases.compare(tag, version) === 0) throw new UpdateError('update.same', 409);
        if (busy(job())) throw new UpdateError('update.busy', 409);
        ensureDir();
        const req = { id: crypto.randomBytes(8).toString('hex'), tag, requestedAt: new Date(now()).toISOString(), by: String(by).slice(0, 80), reason: reason === 'auto' ? 'auto' : 'manual' };
        writeJsonAtomic(file('request.json'), req, { mode: 0o600 });
        if (log) log.info('[UPDATE] install requested:', tag, `(${req.reason}, ${req.by})`);
        return status();
    }

    // Removes a request the agent has not picked up yet.
    function cancel() {
        if (!readRequest()) throw new UpdateError('update.nothingQueued', 409);
        fs.rmSync(file('request.json'), { force: true });
        return status();
    }

    function setPrefs(patch) {
        if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new UpdateError('update.badPrefs');
        const next = prefs();
        for (const k of ['check', 'auto']) {
            if (patch[k] === undefined) continue;
            if (typeof patch[k] !== 'boolean') throw new UpdateError('update.badPrefs');
            next[k] = patch[k];
        }
        // Installing on its own needs to know about releases.
        if (next.auto) next.check = true;
        ensureDir();
        writeJsonAtomic(file('prefs.json'), next);
        return status();
    }

    // One round of the background loop: refresh the list, then install the
    // newest stable release when automatic updates are on. A tag the agent
    // already ran is not queued again on its own: not after a failure, and
    // not after a run that finished without changing the running version.
    async function tick() {
        const p = prefs();
        if (!p.check) return status();
        await check({ force: true });
        if (!p.auto || !AGENT_KINDS.has(kind())) return status();
        const target = stableNewer()[0];
        if (!target || releases.compare(target.tag, MIN_TARGET) < 0) return status();
        const j = job();
        if (busy(j)) return status();
        if (j && j.tag === target.tag) return status();
        try {
            return request(target.tag, { by: 'auto', reason: 'auto' });
        } catch (e) {
            if (log) log.warn('[UPDATE] automatic update not queued:', e.code || e.message);
            return status();
        }
    }

    function start() {
        const run = () => tick().catch((e) => log && log.error('[UPDATE] check failed:', e.message));
        firstTimer = setTimeout(run, FIRST_CHECK_MS);
        firstTimer.unref();
        timer = setInterval(run, CHECK_EVERY_MS);
        timer.unref();
    }

    function stop() {
        clearTimeout(firstTimer);
        clearInterval(timer);
    }

    return { status, check, request, cancel, setPrefs, tick, start, stop, dir };
}

module.exports = { createUpdater, UpdateError, KINDS, AGENT_KINDS, MIN_TARGET };
