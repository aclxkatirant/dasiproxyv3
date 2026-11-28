'use strict';

// Workspace model migration (3.1 -> 3.2). A v3.1 installation has no
// workspaces.json or users.json; this writes them: one workspace, 'default',
// owned by the platform owner (user name 'admin'), who is the existing
// dashboard account. No existing file is moved or rewritten, so going back
// to 3.1 is deleting the two new files.
//
// Idempotent: a second run reports 'present' and writes nothing. --dry-run
// reports what would be written.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { createRegistry } = require('./registry');
const { createRepository } = require('./repository');
const { DEFAULT_WORKSPACE, OWNER_USER } = require('./ids');

const quiet = { info() {}, warn() {}, error() {} };

function stamp(ms) {
    return new Date(ms).toISOString().replace(/[-:]/g, '').replace(/\..*$/, '');
}

function migrateWorkspaces(dataDir, { dryRun = false, now = () => Date.now(), settings = null } = {}) {
    const registry = createRegistry({ dataDir, log: quiet, now });
    const { workspacesFile, usersFile } = registry.files;
    const have = [workspacesFile, usersFile].filter((f) => fs.existsSync(f));
    registry.load();
    const report = {
        action: have.length === 2 ? 'present' : 'created',
        workspaces: registry.listWorkspaces().length,
        users: registry.listUsers().length,
        defaultWorkspace: DEFAULT_WORKSPACE,
        owner: registry.getUser(OWNER_USER).username,
        extraWorkspaces: createRepository({ dataDir }).listIds().length,
    };
    if (report.action === 'present' || dryRun) return report;
    // One of the two files without the other (a broken copy): keep what is
    // there before writing a consistent pair.
    if (have.length) {
        const backupDir = path.join(dataDir, 'backups', `before-workspaces-${stamp(now())}`);
        fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
        for (const f of have) fs.copyFileSync(f, path.join(backupDir, path.basename(f)));
        report.backup = backupDir;
    }
    registry.save();
    if (settings) ensurePlatformSecret(settings);
    return report;
}

// The key that workspace secrets are derived from; made once, kept in
// secrets.json (0600), never shown.
function ensurePlatformSecret(settings) {
    if (settings.get().platformSecret) return false;
    settings.setSecret('platformSecret', crypto.randomBytes(32).toString('base64url'));
    return true;
}

module.exports = { migrateWorkspaces, ensurePlatformSecret };
