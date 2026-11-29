#!/usr/bin/env node
'use strict';

// Keeps docs/openapi.yaml in step with the route table (src/admin/routes.js).
//
//   node scripts/openapi-sync.js           rewrite the generated part
//   node scripts/openapi-sync.js --check   exit 1 when it is out of date
//
// The hand-written part of the document describes the legacy paths in
// detail. The generated part, after the marker line, adds:
//   - every route the hand-written part does not have yet
//   - every workspace route under /api/v1/workspaces/{id}/...
//   - `x-routes`: the whole table (method, path, level, role, token scope),
//     which the leak test suite walks
// Zero dependencies: the YAML is written, never parsed beyond path keys.

const fs = require('fs');
const path = require('path');
const { TABLE } = require('../src/admin/routes');

const FILE = path.join(__dirname, '..', 'docs', 'openapi.yaml');
const MARKER = '# ---- generated from src/admin/routes.js by scripts/openapi-sync.js; do not edit below ----';

const SUMMARY = {
    'GET /api/setup': 'Whether the first-run wizard is open',
    'POST /api/setup': 'First-run wizard: set the password with the one-time code',
    'POST /api/v1/routes/options': 'Change options inside a route (not its target): methods, limits, error pages, microcache, compression, maintenance',
    'POST /api/v1/secrets': 'Set, rotate or remove one secret of the workspace ({ name, value }); the value is never returned',
    'GET /api/v1/metrics/prometheus': 'Prometheus text for this workspace only',
    'GET /api/v1/me': 'The signed-in user and the workspaces they may open',
    'GET /api/v1/me/sessions': 'Open sessions of the signed-in user (no tokens)',
    'POST /api/v1/me/logout-all': 'End every session of the signed-in user',
    'GET /api/v1/workspaces': 'Workspaces the caller may open (the platform owner: all)',
    'POST /api/v1/workspaces': 'Create a workspace ({ name, quotas, portAllowlist })',
    'GET /api/v1/workspaces/{id}': 'One workspace: name, status, quotas, the caller role',
    'POST /api/v1/workspaces/{id}/update': 'Rename, suspend or resume a workspace; set quotas and the port allowlist',
    'POST /api/v1/workspaces/{id}/delete': 'Delete an empty workspace; with { passphrase } the answer carries a final encrypted export',
    'POST /api/v1/workspaces/{id}/export': 'Encrypted export of the workspace ({ passphrase }, at least 12 characters)',
    'POST /api/v1/workspaces/{id}/import': 'Restore settings, secrets, bans and rules from an export ({ export, passphrase }); routes are returned, not applied',
    'GET /api/v1/error-pages': 'Custom error pages of the workspace: which status codes have one',
    'POST /api/v1/error-pages': 'Set ({ code, html }) or remove ({ code }) a custom error page; static HTML only',
    'GET /api/v1/workspaces/{id}/members': 'Members and roles',
    'POST /api/v1/workspaces/{id}/members/set': 'Add a member or change a role ({ username, role })',
    'POST /api/v1/workspaces/{id}/members/remove': 'Remove a member ({ username })',
    'GET /api/v1/workspaces/{id}/admin-access': 'Append-only record of platform-owner access to this workspace',
    'GET /api/v1/users': 'User accounts with their memberships',
    'GET /api/v1/users/check': 'Is this user name free and valid (?username=)',
    'POST /api/v1/users': 'Create an account ({ username, password, workspaceId, role }); the password is hashed and never returned',
    'POST /api/v1/users/status': 'Disable or enable an account ({ id, status })',
    'POST /api/v1/users/reset-password': 'Set a new one-time password ({ id, password }); ends the user sessions',
    'POST /api/v1/users/delete': 'Delete an account ({ id })',
    'GET /api/v1/platform/audit': 'Platform audit log and the admin access entries of every workspace',
    'GET /api/v1/updates': 'Running version, install kind, update agent, known GitHub releases, the switches and the last update job',
    'POST /api/v1/updates/check': 'Fetch the release list from GitHub now (at most once per 30 s)',
    'POST /api/v1/updates/install': 'Queue an install of a release ({ tag }) for the update agent; v3.5.0 or newer, upgrade or downgrade',
    'POST /api/v1/updates/cancel': 'Remove an install request the agent has not picked up yet',
    'POST /api/v1/updates/settings': 'Set { check, auto }: look for releases every 6 h, install new stable releases on their own',
};

const ROLE_TEXT = { viewer: 'viewer or above', editor: 'editor or above', owner: 'workspace owner', platform: 'platform owner only', account: 'any signed-in user' };
const q = (s) => `'${String(s).replace(/'/g, "''")}'`;

function documentedPaths(text) {
    // path -> Set(methods) of the hand-written part
    const out = new Map();
    let current = null;
    for (const line of text.split('\n')) {
        const p = /^ {2}(\/[^\s:]*):(.*)$/.exec(line);
        if (p) {
            current = p[1];
            out.set(current, new Set());
            for (const m of ['get', 'post']) if (new RegExp(`\\b${m}:`).test(p[2])) out.get(current).add(m.toUpperCase());
            continue;
        }
        const m = /^ {4}(get|post):/.exec(line);
        if (m && current) out.get(current).add(m[1].toUpperCase());
    }
    return out;
}

function generate(handWritten) {
    const have = documentedPaths(handWritten);
    const lines = [MARKER];
    const byPath = new Map();
    const add = (p, method, body) => {
        if (!byPath.has(p)) byPath.set(p, []);
        byPath.get(p).push([method.toLowerCase(), body]);
    };
    const idParam = "parameters: [{ name: id, in: path, required: true, schema: { type: string, pattern: '^(default|ws_[a-f0-9]{20})$' } }]";
    for (const e of TABLE) {
        const summary = SUMMARY[e.key] || `${e.method} ${e.path}`;
        const role = e.level === 'public' ? null : e.level === 'account' ? 'account' : e.role;
        const access = role ? ` Needs: ${ROLE_TEXT[role]}.` : '';
        const extra = `x-level: ${e.level}${role ? `, x-role: ${role}` : ''}`;
        if (!(have.get(e.path) && have.get(e.path).has(e.method))) {
            add(e.path, e.method, `{ summary: ${q(summary + (e.level === 'manage' ? ' (multi-user mode; 404 while it is off).' : '.') + access)}, ${e.path.includes('{id}') ? `${idParam}, ` : ''}${extra}, responses: { '200': { description: ok }, '401': { description: auth.required }, '403': { description: forbidden }, '404': { description: 'notFound, workspace.notFound' } } }`);
        }
        if (e.level === 'workspace') {
            add(
                `/api/v1/workspaces/{id}${e.wsPath}`,
                e.method,
                `{ summary: ${q(`Workspace-scoped ${e.method} ${e.path}: the same request and answer, for workspace {id}.${access}`)}, ${idParam}, ${extra}, responses: { '200': { description: ok }, '401': { description: auth.required }, '403': { description: 'forbidden, workspace.suspended' }, '404': { description: workspace.notFound } } }`
            );
        }
    }
    for (const [p, methods] of byPath) {
        // A path the hand-written part already has for another method cannot be listed twice.
        if (have.has(p)) throw new Error(`${p}: add the missing method to the hand-written part of docs/openapi.yaml`);
        lines.push(`  ${p}:`);
        for (const [m, body] of methods) lines.push(`    ${m}: ${body}`);
    }
    lines.push('x-routes:');
    for (const e of TABLE) lines.push(`  - { method: ${e.method}, path: ${q(e.path)}, level: ${e.level}, role: ${e.role || 'none'}, scope: ${e.scope ? q(e.scope) : 'none'}${e.level === 'workspace' ? `, scoped: ${q(`/api/v1/workspaces/{id}${e.wsPath}`)}` : ''} }`);
    return lines.join('\n') + '\n';
}

const text = fs.readFileSync(FILE, 'utf8');
const cut = text.indexOf(MARKER);
const hand = (cut === -1 ? text : text.slice(0, cut)).replace(/\n*$/, '\n');
const next = hand + generate(hand);
if (process.argv.includes('--check')) {
    if (next !== text) {
        process.stderr.write('docs/openapi.yaml is out of date: run node scripts/openapi-sync.js\n');
        process.exit(1);
    }
    process.stdout.write('openapi in sync\n');
} else {
    fs.writeFileSync(FILE, next);
    process.stdout.write(`openapi: ${TABLE.length} routes\n`);
}
