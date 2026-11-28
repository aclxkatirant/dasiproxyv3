'use strict';

// Storage adapter for the documents dasiiproxy rewrites often: dpsession
// fingerprints (dpsessions) and traffic statistics (stats).
//   json    one file per document (<name>.json), atomic writes (default)
//   sqlite  one table in <dataDir>/dasiiproxy.db through node:sqlite, when
//           the Node version has it; WAL mode
// Documents are kept per workspace: scoped(id, fileOf) is the same interface
// bound to one workspace (sqlite: the `workspace` column, part of the
// primary key; json: the files fileOf(name) names, which the workspace
// repository supplies).
// Settings, routes, bans and rules stay JSON files on purpose: they are
// edited by hand and by the CLI, and hot reload watches them.
//
// Writes are debounced and happen off the request path in both backends.

const fs = require('fs');
const path = require('path');
const { createDebouncedWriter } = require('../util/atomic-write');

const DOCS = ['dpsessions', 'stats'];
const DB_FILE = 'dasiiproxy.db';

function sqliteModule() {
    try {
        // Loaded lazily: older Node versions do not have it.
        return require('node:sqlite');
    } catch {
        return null;
    }
}
const sqliteAvailable = () => Boolean(sqliteModule());

function readJsonFile(file) {
    try {
        return { value: JSON.parse(fs.readFileSync(file, 'utf8')), error: null };
    } catch (e) {
        return { value: undefined, error: e.code === 'ENOENT' ? null : e };
    }
}

function createJsonStorage({ dataDir }) {
    const file = (name) => path.join(dataDir, `${name}.json`);
    return {
        kind: 'json',
        read: (name) => readJsonFile(file(name)),
        writer: (name, serialize, opts = {}) => createDebouncedWriter(file(name), serialize, opts),
        writeNow(name, value) {
            fs.writeFileSync(file(name), JSON.stringify(value), { mode: 0o600 });
        },
        scoped: (id, fileOf) => ({
            read: (name) => readJsonFile(fileOf(name)),
            writer: (name, serialize, opts = {}) => createDebouncedWriter(fileOf(name), serialize, { ...opts, mode: 0o600 }),
            writeNow(name, value) {
                fs.mkdirSync(path.dirname(fileOf(name)), { recursive: true, mode: 0o700 });
                fs.writeFileSync(fileOf(name), JSON.stringify(value), { mode: 0o600 });
            },
            // The files go away with the workspace directory.
            remove() {},
        }),
        close() {},
    };
}

function createSqliteStorage({ dataDir }) {
    const mod = sqliteModule();
    if (!mod) throw Object.assign(new Error('storage.sqliteUnavailable'), { code: 'storage.sqliteUnavailable' });
    const dbFile = path.join(dataDir, DB_FILE);
    const db = new mod.DatabaseSync(dbFile);
    try {
        fs.chmodSync(dbFile, 0o600);
    } catch {
        // best effort (Windows)
    }
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL');
    // 3.2 schema: documents are keyed by (workspace, name). A 3.1 table
    // (name only) is rebuilt in one transaction; its rows become the
    // default workspace's.
    const TABLE = "CREATE TABLE docs (workspace TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, value TEXT NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY (workspace, name))";
    const columns = db.prepare('PRAGMA table_info(docs)').all().map((c) => c.name);
    if (!columns.length) db.exec(TABLE);
    else if (!columns.includes('workspace')) {
        db.exec(`BEGIN; ALTER TABLE docs RENAME TO docs_v1; ${TABLE}; INSERT INTO docs (workspace, name, value, updated) SELECT 'default', name, value, updated FROM docs_v1; DROP TABLE docs_v1; COMMIT`);
    }
    db.exec('CREATE INDEX IF NOT EXISTS docs_workspace ON docs (workspace)');
    const get = db.prepare('SELECT value FROM docs WHERE workspace = ? AND name = ?');
    const put = db.prepare('INSERT INTO docs (workspace, name, value, updated) VALUES (?, ?, ?, ?) ON CONFLICT(workspace, name) DO UPDATE SET value = excluded.value, updated = excluded.updated');
    const drop = db.prepare('DELETE FROM docs WHERE workspace = ?');
    const DEFAULT = 'default';
    let closed = false;

    function read(name, workspace = DEFAULT) {
        try {
            const row = get.get(workspace, name);
            return { value: row ? JSON.parse(row.value) : undefined, error: null };
        } catch (e) {
            return { value: undefined, error: e };
        }
    }
    function writeText(name, text, workspace = DEFAULT) {
        if (!closed) put.run(workspace, name, text, Date.now());
    }
    // Same interface as createDebouncedWriter: schedule() and flush().
    function writer(name, serialize, { delayMs = 1000, onError = () => {} } = {}, workspace = DEFAULT) {
        let timer = null;
        const run = () => {
            timer = null;
            try {
                writeText(name, serialize(), workspace);
            } catch (e) {
                onError(e);
            }
        };
        return {
            schedule() {
                if (!timer) {
                    timer = setTimeout(run, delayMs);
                    timer.unref();
                }
            },
            flush() {
                if (timer) {
                    clearTimeout(timer);
                    run();
                }
                return Promise.resolve();
            },
        };
    }
    return {
        kind: 'sqlite',
        read,
        writer,
        writeNow: (name, value) => writeText(name, JSON.stringify(value)),
        scoped: (id) => ({
            read: (name) => read(name, id),
            writer: (name, serialize, opts) => writer(name, serialize, opts, id),
            writeNow: (name, value) => writeText(name, JSON.stringify(value), id),
            remove() {
                if (!closed && id !== DEFAULT) drop.run(id);
            },
        }),
        close() {
            if (!closed) {
                closed = true;
                db.close();
            }
        },
    };
}

// kind 'sqlite' falls back to json (with a log line) when unavailable.
function createStorage({ dataDir, kind = 'json', log }) {
    if (kind === 'sqlite') {
        if (sqliteAvailable()) return createSqliteStorage({ dataDir });
        if (log) log.error('[STORAGE] node:sqlite is not available in this Node version; using JSON files');
    }
    return createJsonStorage({ dataDir });
}

// Copies every document from one backend to the other (server stopped).
// workspaces: [{ id, fileOf }] for the workspaces besides the default one.
function migrateStorage({ dataDir, to, workspaces = [] }) {
    if (to !== 'json' && to !== 'sqlite') throw Object.assign(new Error('storage.kind'), { code: 'storage.kind' });
    if (to === 'sqlite' && !sqliteAvailable()) throw Object.assign(new Error('storage.sqliteUnavailable'), { code: 'storage.sqliteUnavailable' });
    const from = to === 'sqlite' ? createJsonStorage({ dataDir }) : createSqliteStorage({ dataDir });
    const target = to === 'sqlite' ? createSqliteStorage({ dataDir }) : createJsonStorage({ dataDir });
    const copied = [];
    try {
        for (const name of DOCS) {
            const r = from.read(name);
            if (r.error) throw Object.assign(new Error(`storage.read ${name}`), { code: 'storage.read' });
            if (r.value === undefined) continue;
            target.writeNow(name, r.value);
            copied.push(name);
        }
        for (const ws of workspaces) {
            const src = from.scoped(ws.id, ws.fileOf);
            const dst = target.scoped(ws.id, ws.fileOf);
            for (const name of DOCS) {
                const r = src.read(name);
                if (r.error) throw Object.assign(new Error(`storage.read ${name}`), { code: 'storage.read' });
                if (r.value === undefined) continue;
                dst.writeNow(name, r.value);
                copied.push(`${ws.id}:${name}`);
            }
        }
    } finally {
        from.close();
        target.close();
    }
    return { to, copied };
}

module.exports = { createStorage, migrateStorage, sqliteAvailable, DOCS, DB_FILE };
