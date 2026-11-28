#!/usr/bin/env node
'use strict';

// dasiiproxy command line. User-facing output is Turkish (locales/tr.json).
//   dasiiproxy set-password      prompt (hidden) and store a scrypt hash
//   dasiiproxy set-password --stdin   read the password from stdin (scripts)
//   dasiiproxy gen-key           create a new dpsession API key (shown once)
//   dasiiproxy status            install summary, and whether the server runs
//   dasiiproxy add <domain> <port|maintenance>, remove <domain>
//   dasiiproxy ban <ip|cidr> [--minutes N] [--reason TEXT], unban <ip|cidr>
//   dasiiproxy backup [--out FILE] [--passphrase-stdin]
//   dasiiproxy restore <FILE> [--passphrase-stdin]
//   dasiiproxy migrate [--from V2_DIR] [--dry-run]
//   dasiiproxy attack on|off|auto|status
//   dasiiproxy multiuser enable|disable|status
//   dasiiproxy migrate-storage --to sqlite|json   (stop the server first)
//   dasiiproxy config export [--out FILE] | validate FILE | diff FILE | apply FILE [--dry-run]
//   dasiiproxy upstream add|remove|drain <domain> <host:port|unix:/path> [--weight N] [--backup] [--https] [--insecure] [--undrain]
// Data directory: DASIIPROXY_DATA_DIR or the install directory.

const path = require('path');
const { t } = require('../src/i18n');
const { createSettings } = require('../src/config/settings');
const { hashPassword, hashPasswordSync, passwordProblem } = require('../src/admin/password');
const { generateApiKey } = require('../src/sessions/api');
const { openTty, readLine, readStdinLine } = require('../src/cli/prompt');
const cmds = require('../src/cli/commands');

// "--name value" or "--name=value"; undefined when absent.
function flag(args, name) {
    for (let i = 0; i < args.length; i++) {
        if (args[i] === `--${name}`) return args[i + 1];
        if (args[i].startsWith(`--${name}=`)) return args[i].slice(name.length + 3);
    }
    return undefined;
}
const VALUE_FLAGS = /^--(minutes|reason|out|from|weight|to)$/;
const positional = (args) => args.filter((a, i) => !a.startsWith('--') && !(i > 0 && VALUE_FLAGS.test(args[i - 1])));
const yesNo = (v) => t(v ? 'cli.yes' : 'cli.no');

const dataDir = process.env.DASIIPROXY_DATA_DIR || path.join(__dirname, '..');

function out(s) {
    process.stdout.write(`${s}\n`);
}

async function setPassword(args) {
    const fromStdin = args.includes('--stdin');
    const input = fromStdin ? null : openTty();
    const first = fromStdin ? await readStdinLine() : await readLine(input, t('cli.passwordPrompt'), { hidden: true });
    if (!fromStdin) {
        const second = await readLine(input, t('cli.passwordConfirm'), { hidden: true });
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
    if (cmd === 'status') {
        const s = await cmds.status(dataDir);
        out(t('cli.status', { ...s, running: yesNo(s.running), passwordSet: yesNo(s.passwordSet), twoFactor: yesNo(s.twoFactor) }));
        return 0;
    }
    if (cmd === 'add') {
        const [domain, port] = positional(args);
        const r = cmds.addRoute(dataDir, domain, port);
        if (!r.ok) {
            out(t(r.error === 'port' ? 'errors.portInvalid' : 'errors.domainInvalid', { domain: String(domain) }));
            return 1;
        }
        out(t('cli.routeAdded', { domain: r.host, port }));
        out(t('cli.reloadHint'));
        return 0;
    }
    if (cmd === 'remove') {
        const [domain] = positional(args);
        if (!cmds.removeRoute(dataDir, domain)) {
            out(t('errors.domainNotFound'));
            return 1;
        }
        out(t('cli.routeRemoved', { domain }));
        out(t('cli.reloadHint'));
        return 0;
    }
    if (cmd === 'ban') {
        const [target] = positional(args);
        const minutes = Number(flag(args, 'minutes') || 0);
        if (!Number.isInteger(minutes) || minutes < 0) {
            out(t('errors.banDuration'));
            return 1;
        }
        const entry = await cmds.ban(dataDir, target, { minutes, reason: flag(args, 'reason') || 'manual' });
        if (!entry) {
            out(t('errors.ipRequired'));
            return 1;
        }
        out(t(minutes ? 'cli.bannedFor' : 'cli.banned', { target: entry.target, minutes }));
        out(t('cli.reloadHint'));
        return 0;
    }
    if (cmd === 'unban') {
        const [target] = positional(args);
        if (!(await cmds.unban(dataDir, target))) {
            out(t('errors.banNotFound'));
            return 1;
        }
        out(t('cli.unbanned', { target }));
        out(t('cli.reloadHint'));
        return 0;
    }
    if (cmd === 'backup' || cmd === 'restore') {
        const passphrase = args.includes('--passphrase-stdin') ? await readStdinLine() : undefined;
        if (cmd === 'backup') {
            const r = cmds.createBackup(dataDir, { out: flag(args, 'out'), passphrase });
            out(t(r.encrypted ? 'cli.backupEncrypted' : 'cli.backupPlain', { file: r.file, count: r.files.length }));
            return 0;
        }
        const [file] = positional(args);
        try {
            const r = cmds.restoreBackup(dataDir, file, { passphrase });
            out(t('cli.restored', { count: r.restored.length, safety: r.safetyBackup }));
            out(t('cli.reloadHint'));
            return 0;
        } catch (e) {
            const key = { PASSPHRASE: 'cli.passphraseRequired', DECRYPT: 'cli.decryptFailed' }[e.code] || 'cli.backupInvalid';
            out(t(key));
            return 1;
        }
    }
    if (cmd === 'upstream') {
        const [sub, domain, target] = positional(args);
        if (!['add', 'remove', 'drain'].includes(sub) || !domain || !target) {
            out(t('cli.upstreamUsage'));
            return 1;
        }
        const r = cmds.upstreamChange(dataDir, domain, sub, target, {
            weight: flag(args, 'weight') ? Number(flag(args, 'weight')) : undefined,
            backup: args.includes('--backup'),
            https: args.includes('--https'),
            insecure: args.includes('--insecure'),
            undrain: args.includes('--undrain'),
        });
        if (!r.ok) {
            out(t(`cli.upstreamErrors.${r.error}`));
            return 1;
        }
        out(t(`cli.upstreamDone.${sub === 'drain' && args.includes('--undrain') ? 'undrain' : sub}`, { domain, target }));
        out(t('cli.reloadHint'));
        return 0;
    }
    if (cmd === 'migrate-storage') {
        const to = flag(args, 'to');
        try {
            const r = cmds.migrateStorageCmd(dataDir, to);
            out(t('cli.storageMigrated', { to: r.to, docs: r.copied.join(', ') || '-' }));
            return 0;
        } catch (e) {
            out(t(e.code === 'storage.sqliteUnavailable' ? 'cli.storageNoSqlite' : 'cli.storageUsage'));
            return 1;
        }
    }
    if (cmd === 'config') {
        const [sub, file] = positional(args);
        if (sub === 'export') {
            const text = `${JSON.stringify(cmds.configExport(dataDir), null, 2)}\n`;
            const target = flag(args, 'out');
            if (target) {
                require('fs').writeFileSync(target, text, { mode: 0o600 });
                out(t('cli.configExported', { file: target }));
            } else process.stdout.write(text);
            return 0;
        }
        if (!['validate', 'diff', 'apply'].includes(sub) || !file) {
            out(t('cli.configUsage'));
            return 1;
        }
        const dryRun = args.includes('--dry-run');
        const r = sub === 'validate' ? cmds.configCheck(dataDir, file) : sub === 'diff' ? cmds.configDiff(dataDir, file) : cmds.configApply(dataDir, file, { dryRun });
        if (r.error) {
            out(t(`cli.configError.${r.error.split('.')[1]}`, { file }));
            return 1;
        }
        if (!r.check.ok) {
            for (const e of r.check.errors) out(t('cli.configInvalid', { path: e.path, code: e.code }));
            return 1;
        }
        if (sub === 'validate') {
            out(t('cli.configValid'));
            return 0;
        }
        if (!r.changes.length) out(t('cli.configNoChanges'));
        for (const c of r.changes) out(t('cli.configChange', { section: c.section, key: c.key, change: t(`cli.configChanges.${c.change}`) }));
        if (sub === 'apply' && !dryRun) {
            out(t('cli.configApplied', { backup: r.backupDir }));
            out(t('cli.reloadHint'));
        }
        return 0;
    }
    if (cmd === 'attack') {
        const [sub] = positional(args);
        if (sub === 'status' || sub === undefined) {
            const st = cmds.attackStatus(dataDir);
            const state = st && ['normal', 'elevated', 'attack', 'recovering'].includes(st.state) ? st.state : 'unknown';
            out(t('cli.attackStatus', { state: t(`cli.attackStates.${state}`), override: st && st.override ? t('cli.attackOverride', { mode: st.override }) : '', since: st && st.since ? new Date(st.since).toISOString() : '-' }));
            return 0;
        }
        if (!cmds.attackRequest(dataDir, sub)) {
            out(t('cli.attackUsage'));
            return 1;
        }
        out(t('cli.attackRequested', { mode: sub }));
        return 0;
    }
    if (cmd === 'multiuser') {
        const [sub] = positional(args);
        if (sub !== undefined && !['enable', 'disable', 'status'].includes(sub)) {
            out(t('cli.multiUserUsage'));
            return 1;
        }
        const r = cmds.multiUser(dataDir, sub || 'status');
        if (sub === 'enable') out(t('cli.multiUserEnabled'));
        if (sub === 'disable') out(t('cli.multiUserDisabled'));
        out(t('cli.multiUserStatus', { state: t(r.enabled ? 'cli.stateOn' : 'cli.stateOff'), workspaces: r.workspaces, users: r.users }));
        if (sub === 'enable' || sub === 'disable') out(t('cli.reloadHint'));
        return 0;
    }
    if (cmd === 'migrate') {
        const dryRun = args.includes('--dry-run');
        const report = cmds.migrate(dataDir, { from: flag(args, 'from') || dataDir, dryRun });
        for (const st of report.steps) {
            const { file, action, ...detail } = st;
            out(t('cli.migrateStep', { file, action: t(`cli.migrateAction.${action}`), detail: JSON.stringify(detail) }));
        }
        for (const w of report.warnings) out(t(`cli.migrateWarn.${w.code.replace(/\.(\w)/g, (m, c) => c.toUpperCase())}`, { domain: w.domain || '', keys: (w.keys || []).join(', ') }));
        out(t(dryRun ? 'cli.migrateDry' : 'cli.migrateDone', { backup: report.backup || '', report: report.reportFile || '' }));
        return 0;
    }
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
