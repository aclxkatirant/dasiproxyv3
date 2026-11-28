'use strict';

// Repository layer: the only code that turns a workspace into file paths.
//
// Every function takes a workspace context as its first argument. A context
// can only be made by repo.context(id), which validates the id, so there is
// no way to ask for "file X" without saying whose file it is, and no way to
// smuggle a path in: file and directory names come from the fixed tables
// below, never from a caller.
//
// Layout:
//   <dataDir>/                    the 'default' workspace (the v3.1 layout,
//                                 unchanged) and the platform files
//   <dataDir>/workspaces/<id>/    every other workspace, mode 0700,
//                                 files 0600
//
// scripts/lint.js forbids any other file touching the workspaces directory.

const fs = require('fs');
const path = require('path');
const { writeFileAtomicSync } = require('../util/atomic-write');
const { DEFAULT_WORKSPACE, isWorkspaceId } = require('./ids');

const WORKSPACES_DIR = 'workspaces';

// Logical name -> file name inside a workspace directory.
const FILES = Object.freeze({
    routes: 'vhosts.json',
    bans: 'blacklist.json',
    rules: 'rules.json',
    rulesHistory: 'rules-history.json',
    settings: 'workspace.json',
    secrets: 'workspace-secrets.json',
    tokens: 'api-tokens.json',
    audit: 'audit.log',
    adminAccess: 'admin-access.log',
    sessions: 'dpsessions.json',
    stats: 'stats.json',
});
const DIRS = Object.freeze({ logs: 'logs', backups: 'backups', errorPages: 'error-pages' });

class WorkspaceError extends Error {
    constructor(code) {
        super(code);
        this.code = code;
    }
}

const issued = new WeakSet();

class WorkspaceContext {
    constructor(id, dir) {
        this.id = id;
        this.dir = dir;
        this.isDefault = id === DEFAULT_WORKSPACE;
        Object.freeze(this);
    }
}

function createRepository({ dataDir }) {
    const base = path.resolve(dataDir);
    const root = path.join(base, WORKSPACES_DIR);

    // The only way to obtain a context. Throws on anything that is not a
    // generated id.
    function context(id) {
        if (!isWorkspaceId(id)) throw new WorkspaceError('workspace.id');
        const dir = id === DEFAULT_WORKSPACE ? base : path.join(root, id);
        // Belt and braces: the id pattern already excludes separators and dots.
        if (id !== DEFAULT_WORKSPACE && path.dirname(dir) !== root) throw new WorkspaceError('workspace.id');
        const ctx = new WorkspaceContext(id, dir);
        issued.add(ctx);
        return ctx;
    }

    function need(ctx) {
        if (!ctx || !issued.has(ctx)) throw new WorkspaceError('workspace.context');
        return ctx;
    }

    function file(ctx, name) {
        need(ctx);
        if (!Object.prototype.hasOwnProperty.call(FILES, name)) throw new WorkspaceError('workspace.file');
        return path.join(ctx.dir, FILES[name]);
    }

    function dir(ctx, name) {
        need(ctx);
        if (name === undefined) return ctx.dir;
        if (!Object.prototype.hasOwnProperty.call(DIRS, name)) throw new WorkspaceError('workspace.file');
        return path.join(ctx.dir, DIRS[name]);
    }

    // Creates the workspace directory (0700) and, when named, one of its
    // sub-directories. The default workspace's directory is the data dir.
    function ensure(ctx, name) {
        const target = dir(ctx, name);
        fs.mkdirSync(target, { recursive: true, mode: ctx.isDefault ? undefined : 0o700 });
        return target;
    }

    function exists(ctx) {
        need(ctx);
        return fs.existsSync(ctx.dir);
    }

    function readJson(ctx, name, fallback) {
        const f = file(ctx, name);
        try {
            return JSON.parse(fs.readFileSync(f, 'utf8'));
        } catch (e) {
            if (e.code === 'ENOENT') return fallback;
            throw e;
        }
    }

    function writeJson(ctx, name, value) {
        const f = file(ctx, name);
        ensure(ctx);
        writeFileAtomicSync(f, JSON.stringify(value, null, 2), ctx.isDefault ? {} : { mode: 0o600 });
    }

    // Deletes a workspace directory with everything in it. Never the default
    // workspace (that would be the whole data directory).
    function remove(ctx) {
        need(ctx);
        if (ctx.isDefault) throw new WorkspaceError('workspace.default');
        fs.rmSync(ctx.dir, { recursive: true, force: true });
    }

    // Ids that have a directory; anything else in there is ignored.
    function listIds() {
        try {
            return fs.readdirSync(root, { withFileTypes: true }).filter((e) => e.isDirectory() && isWorkspaceId(e.name) && e.name !== DEFAULT_WORKSPACE).map((e) => e.name);
        } catch {
            return [];
        }
    }

    return { context, file, dir, ensure, exists, readJson, writeJson, remove, listIds, isContext: (ctx) => Boolean(ctx) && issued.has(ctx), root };
}

module.exports = { createRepository, WorkspaceError, FILES, DIRS, WORKSPACES_DIR };
