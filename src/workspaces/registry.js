'use strict';

// Workspaces, users and memberships (the control-plane model).
//
//   workspaces.json  { version, workspaces: [...], memberships: [...] }
//   users.json       { version, users: [...] }   mode 0600 (password hashes)
//
// The model is the same in every installation: without these files there is
// one workspace, 'default', and one user, 'owner' (the platform owner, the
// existing dashboard account). The owner's password and TOTP secret stay in
// secrets.json, so the v3.1 login keeps working whether multi-user mode is
// on or off, and switching the mode changes no credentials.
//
// Fixed rules, enforced here so no caller can forget them:
//   - the platform owner cannot be deleted, disabled or demoted, and no
//     second platform admin can be made
//   - the default workspace cannot be deleted or suspended; its extra
//     members are editors or viewers, never owners (the platform owner is
//     its only owner)
//   - user names are unique without regard to case

const fs = require('fs');
const path = require('path');
const { writeFileAtomicSync } = require('../util/atomic-write');
const { DEFAULT_WORKSPACE, OWNER_USER, isWorkspaceId, isUserId, newWorkspaceId, newUserId } = require('./ids');

const ROLES = ['viewer', 'editor', 'owner'];
// Roles an extra member of the default workspace may have (v3.2.1): an owner
// there would manage the members and secrets of the platform owner's own
// workspace.
const DEFAULT_ROLES = ['viewer', 'editor'];
const ROLE_RANK = Object.freeze({ viewer: 1, editor: 2, owner: 3, platform: 4 });
const USERNAME = /^[a-z0-9._-]{3,32}$/;
const RESERVED = new Set(['admin', 'administrator', 'root', 'system', 'owner', 'platform', 'default', 'dasiiproxy', 'support', 'security', 'null', 'undefined', 'api', 'me']);
const MAX_WORKSPACES = 200;
const MAX_USERS = 1000;

// Generous defaults: nothing changes for an installation that never sets one.
// 0 means "no limit of its own" (the platform limit still applies).
const DEFAULT_QUOTAS = Object.freeze({ maxRoutes: 200, maxRules: 200, logRetentionDays: 14, maxConnections: 0, cacheMB: 0, requestsPerSecond: 0, rateLimitMax: 0 });
const QUOTA_LIMITS = Object.freeze({ maxRoutes: 10000, maxRules: 200, logRetentionDays: 3650, maxConnections: 1000000, cacheMB: 65536, requestsPerSecond: 1000000, rateLimitMax: 1000000 });

class RegistryError extends Error {
    constructor(code, field) {
        super(code);
        this.code = code;
        this.field = field;
    }
}

function normalizeUsername(raw) {
    if (typeof raw !== 'string') return null;
    const name = raw.trim().toLowerCase();
    return USERNAME.test(name) ? name : null;
}

function cleanQuotas(raw, base = DEFAULT_QUOTAS) {
    const out = { ...base };
    if (raw === undefined || raw === null) return out;
    if (typeof raw !== 'object' || Array.isArray(raw)) throw new RegistryError('workspace.quotas', 'quotas');
    for (const key of Object.keys(raw)) {
        if (!Object.prototype.hasOwnProperty.call(DEFAULT_QUOTAS, key)) throw new RegistryError('workspace.quotas', `quotas.${String(key).slice(0, 40)}`);
        const v = raw[key];
        if (!Number.isInteger(v) || v < 0 || v > QUOTA_LIMITS[key]) throw new RegistryError('workspace.quotas', `quotas.${key}`);
        out[key] = v;
    }
    return out;
}

function slugOf(name) {
    const s = String(name)
        .toLowerCase()
        .normalize('NFKD')
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 40);
    return s || 'workspace';
}

function createRegistry({ dataDir, log, now = () => Date.now(), random, readOnly = false }) {
    const workspacesFile = path.join(dataDir, 'workspaces.json');
    const usersFile = path.join(dataDir, 'users.json');
    let workspaces = new Map();
    let users = new Map();
    let memberships = []; // { userId, workspaceId, role }
    let stored = false;

    const defaultWorkspace = () => ({ id: DEFAULT_WORKSPACE, name: 'Default', slug: DEFAULT_WORKSPACE, status: 'active', quotas: { ...DEFAULT_QUOTAS }, portAllowlist: [], createdAt: now() });
    const ownerUser = () => ({ id: OWNER_USER, username: 'admin', isPlatformAdmin: true, status: 'active', createdAt: now() });

    function readFile(file) {
        try {
            return JSON.parse(fs.readFileSync(file, 'utf8'));
        } catch (e) {
            if (e.code !== 'ENOENT' && log) log.error('[WORKSPACES]', path.basename(file), 'could not be read:', e.message);
            return e.code === 'ENOENT' ? undefined : null;
        }
    }

    // Reads both files. Entries that do not pass validation are dropped with
    // a log line instead of being trusted; the owner and the default
    // workspace always exist afterwards.
    function load() {
        const w = readFile(workspacesFile);
        const u = readFile(usersFile);
        if (w === null || u === null) return false; // unreadable: keep what is in memory
        stored = w !== undefined;
        const nextW = new Map();
        const nextU = new Map();
        const nextM = [];
        for (const raw of (w && Array.isArray(w.workspaces) ? w.workspaces : [])) {
            if (!raw || !isWorkspaceId(raw.id) || nextW.has(raw.id) || typeof raw.name !== 'string') continue;
            let quotas;
            try {
                quotas = cleanQuotas(raw.quotas);
            } catch {
                quotas = { ...DEFAULT_QUOTAS };
            }
            nextW.set(raw.id, {
                id: raw.id,
                name: raw.name.slice(0, 60),
                slug: typeof raw.slug === 'string' && /^[a-z0-9-]{1,40}$/.test(raw.slug) ? raw.slug : slugOf(raw.name),
                status: raw.id !== DEFAULT_WORKSPACE && raw.status === 'suspended' ? 'suspended' : 'active',
                quotas,
                portAllowlist: cleanPorts(raw.portAllowlist, true),
                createdAt: Number.isFinite(raw.createdAt) ? raw.createdAt : now(),
            });
        }
        if (!nextW.has(DEFAULT_WORKSPACE)) nextW.set(DEFAULT_WORKSPACE, defaultWorkspace());
        for (const raw of (u && Array.isArray(u.users) ? u.users : [])) {
            if (!raw || !isUserId(raw.id) || nextU.has(raw.id)) continue;
            const username = normalizeUsername(raw.username);
            if (!username || [...nextU.values()].some((x) => x.username === username)) continue;
            if (raw.id === OWNER_USER) {
                nextU.set(OWNER_USER, { id: OWNER_USER, username, isPlatformAdmin: true, status: 'active', createdAt: Number.isFinite(raw.createdAt) ? raw.createdAt : now() });
                continue;
            }
            nextU.set(raw.id, {
                id: raw.id,
                username,
                passwordHash: typeof raw.passwordHash === 'string' ? raw.passwordHash : '',
                totpSecret: typeof raw.totpSecret === 'string' && raw.totpSecret ? raw.totpSecret : null,
                status: raw.status === 'disabled' ? 'disabled' : 'active',
                isPlatformAdmin: false, // there is exactly one platform admin: the owner
                mustChangePassword: raw.mustChangePassword === true,
                passwordChangedAt: Number.isFinite(raw.passwordChangedAt) ? raw.passwordChangedAt : null,
                createdAt: Number.isFinite(raw.createdAt) ? raw.createdAt : now(),
            });
        }
        if (!nextU.has(OWNER_USER)) {
            const o = ownerUser();
            // A stored user may already hold the name 'admin' only if someone edited the file; the owner wins.
            for (const [id, x] of nextU) if (x.username === o.username) nextU.delete(id);
            nextU.set(OWNER_USER, o);
        }
        for (const raw of (w && Array.isArray(w.memberships) ? w.memberships : [])) {
            if (!raw || !nextU.has(raw.userId) || !nextW.has(raw.workspaceId) || !ROLES.includes(raw.role)) continue;
            if (raw.userId === OWNER_USER || (raw.workspaceId === DEFAULT_WORKSPACE && !DEFAULT_ROLES.includes(raw.role))) continue;
            if (nextM.some((m) => m.userId === raw.userId && m.workspaceId === raw.workspaceId)) continue;
            nextM.push({ userId: raw.userId, workspaceId: raw.workspaceId, role: raw.role });
        }
        workspaces = nextW;
        users = nextU;
        memberships = nextM;
        return true;
    }

    function save() {
        if (readOnly) return;
        writeFileAtomicSync(workspacesFile, JSON.stringify({ version: 1, workspaces: [...workspaces.values()], memberships }, null, 2));
        writeFileAtomicSync(usersFile, JSON.stringify({ version: 1, users: [...users.values()] }, null, 2), { mode: 0o600 });
        stored = true;
    }

    function cleanPorts(raw, lenient = false) {
        if (raw === undefined || raw === null) return [];
        const bad = () => {
            if (lenient) return [];
            throw new RegistryError('workspace.ports', 'portAllowlist');
        };
        if (!Array.isArray(raw) || raw.length > 100) return bad();
        const out = [];
        for (const item of raw) {
            // A port (3000) or a range ("3000-3099").
            const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(String(item));
            const from = m ? Number(m[1]) : 0;
            const to = m ? Number(m[2] || m[1]) : 0;
            if (!m || from < 1 || to > 65535 || from > to) return bad();
            out.push(from === to ? String(from) : `${from}-${to}`);
        }
        return out;
    }

    const copy = (o) => (o ? { ...o, ...(o.quotas ? { quotas: { ...o.quotas } } : {}), ...(o.portAllowlist ? { portAllowlist: [...o.portAllowlist] } : {}) } : null);

    // ---------------------------------------------------------- workspaces
    function uniqueSlug(wanted, exceptId) {
        const taken = new Set([...workspaces.values()].filter((w) => w.id !== exceptId).map((w) => w.slug));
        let slug = wanted;
        for (let i = 2; taken.has(slug); i++) slug = `${wanted.slice(0, 36)}-${i}`;
        return slug;
    }

    function cleanName(name) {
        if (typeof name !== 'string' || !name.trim() || name.length > 60 || /[\u0000-\u001f\u007f]/.test(name)) throw new RegistryError('workspace.name', 'name');
        return name.trim();
    }

    function createWorkspace({ name, quotas, portAllowlist } = {}) {
        const clean = cleanName(name);
        if (workspaces.size >= MAX_WORKSPACES) throw new RegistryError('workspace.limit');
        let id = newWorkspaceId(random);
        while (workspaces.has(id)) id = newWorkspaceId(random);
        const ws = { id, name: clean, slug: uniqueSlug(slugOf(clean)), status: 'active', quotas: cleanQuotas(quotas), portAllowlist: cleanPorts(portAllowlist), createdAt: now() };
        workspaces.set(id, ws);
        save();
        return copy(ws);
    }

    function updateWorkspace(id, patch = {}) {
        const ws = workspaces.get(id);
        if (!ws) throw new RegistryError('workspace.notFound');
        const next = { ...ws };
        if (patch.name !== undefined) {
            next.name = cleanName(patch.name);
            if (id !== DEFAULT_WORKSPACE) next.slug = uniqueSlug(slugOf(next.name), id);
        }
        if (patch.status !== undefined) {
            if (!['active', 'suspended'].includes(patch.status)) throw new RegistryError('workspace.status', 'status');
            if (id === DEFAULT_WORKSPACE && patch.status !== 'active') throw new RegistryError('workspace.default');
            next.status = patch.status;
        }
        if (patch.quotas !== undefined) next.quotas = cleanQuotas(patch.quotas, ws.quotas);
        if (patch.portAllowlist !== undefined) next.portAllowlist = cleanPorts(patch.portAllowlist);
        workspaces.set(id, next);
        save();
        return copy(next);
    }

    // The caller checks that the workspace has no routes left.
    function removeWorkspace(id) {
        if (id === DEFAULT_WORKSPACE) throw new RegistryError('workspace.default');
        if (!workspaces.delete(id)) throw new RegistryError('workspace.notFound');
        memberships = memberships.filter((m) => m.workspaceId !== id);
        save();
    }

    // ---------------------------------------------------------------- users
    function usernameProblem(raw) {
        const username = normalizeUsername(raw);
        if (!username) return 'user.username.invalid';
        if (RESERVED.has(username)) return 'user.username.reserved';
        if ([...users.values()].some((u) => u.username === username)) return 'user.username.taken';
        return null;
    }

    function createUser({ username, passwordHash, mustChangePassword = true }) {
        const problem = usernameProblem(username);
        if (problem) throw new RegistryError(problem, 'username');
        if (typeof passwordHash !== 'string' || !passwordHash) throw new RegistryError('user.password', 'password');
        if (users.size >= MAX_USERS) throw new RegistryError('user.limit');
        let id = newUserId(random);
        while (users.has(id)) id = newUserId(random);
        const user = { id, username: normalizeUsername(username), passwordHash, totpSecret: null, status: 'active', isPlatformAdmin: false, mustChangePassword: Boolean(mustChangePassword), passwordChangedAt: null, createdAt: now() };
        users.set(id, user);
        save();
        return publicUser(user);
    }

    const protectOwner = (id) => {
        if (id === OWNER_USER) throw new RegistryError('user.owner.protected');
    };
    function mutableUser(id) {
        protectOwner(id);
        const u = users.get(id);
        if (!u) throw new RegistryError('user.notFound');
        return u;
    }

    function setPassword(id, passwordHash, { mustChangePassword = false } = {}) {
        const u = mutableUser(id);
        if (typeof passwordHash !== 'string' || !passwordHash) throw new RegistryError('user.password', 'password');
        users.set(id, { ...u, passwordHash, mustChangePassword: Boolean(mustChangePassword), passwordChangedAt: now() });
        save();
    }
    function setTotp(id, secret) {
        const u = mutableUser(id);
        users.set(id, { ...u, totpSecret: secret || null });
        save();
    }
    function setStatus(id, status) {
        const u = mutableUser(id);
        if (!['active', 'disabled'].includes(status)) throw new RegistryError('user.status', 'status');
        users.set(id, { ...u, status });
        save();
    }
    function removeUser(id) {
        mutableUser(id);
        users.delete(id);
        memberships = memberships.filter((m) => m.userId !== id);
        save();
    }
    // The owner's display name may be changed (decision 5: "unless one was
    // already configured"); nothing else about the owner can.
    function renameOwner(username) {
        const name = normalizeUsername(username);
        if (!name || [...users.values()].some((u) => u.username === name && u.id !== OWNER_USER)) throw new RegistryError('user.username.invalid', 'username');
        users.set(OWNER_USER, { ...users.get(OWNER_USER), username: name });
        save();
    }

    // A user's own profile picture (the owner's too): only the link is kept,
    // the browser loads it; nothing is fetched or stored here. '' removes it.
    function setAvatar(id, url) {
        const u = users.get(id);
        if (!u) throw new RegistryError('user.notFound');
        if (avatarUrlProblem(url)) throw new RegistryError('user.avatar', 'url');
        users.set(id, { ...u, avatarUrl: url ? new URL(url).href : null });
        save();
    }

    // Never includes the password hash or the TOTP secret.
    function publicUser(u) {
        return u ? { id: u.id, username: u.username, status: u.status, isPlatformAdmin: Boolean(u.isPlatformAdmin), mustChangePassword: Boolean(u.mustChangePassword), twoFactor: Boolean(u.totpSecret), avatarUrl: avatarOf(u), createdAt: u.createdAt } : null;
    }

    // ---------------------------------------------------------- memberships
    function setMembership(userId, workspaceId, role) {
        protectOwner(userId); // the owner is platform admin everywhere; a role would be a demotion
        if (!users.has(userId)) throw new RegistryError('user.notFound');
        if (!workspaces.has(workspaceId)) throw new RegistryError('workspace.notFound');
        if (!ROLES.includes(role)) throw new RegistryError('membership.role', 'role');
        if (workspaceId === DEFAULT_WORKSPACE && !DEFAULT_ROLES.includes(role)) throw new RegistryError('workspace.default.role', 'role');
        memberships = memberships.filter((m) => !(m.userId === userId && m.workspaceId === workspaceId));
        memberships.push({ userId, workspaceId, role });
        save();
    }
    function removeMembership(userId, workspaceId) {
        const before = memberships.length;
        memberships = memberships.filter((m) => !(m.userId === userId && m.workspaceId === workspaceId));
        if (memberships.length === before) throw new RegistryError('membership.notFound');
        save();
    }

    // 'platform' for the owner, the membership role, or null.
    function roleOf(userId, workspaceId) {
        if (!workspaces.has(workspaceId)) return null;
        if (userId === OWNER_USER) return 'platform';
        const u = users.get(userId);
        if (!u || u.status !== 'active') return null;
        const m = memberships.find((x) => x.userId === userId && x.workspaceId === workspaceId);
        return m ? m.role : null;
    }

    return {
        load,
        save,
        stored: () => stored,
        files: { workspacesFile, usersFile },
        // workspaces
        listWorkspaces: () => [...workspaces.values()].map(copy),
        getWorkspace: (id) => copy(workspaces.get(id)),
        findWorkspace: (idOrSlug) => copy(workspaces.get(idOrSlug) || [...workspaces.values()].find((w) => w.slug === idOrSlug)),
        createWorkspace,
        updateWorkspace,
        removeWorkspace,
        // users
        listUsers: () => [...users.values()].map(publicUser),
        getUser: (id) => publicUser(users.get(id)),
        findUser: (username) => publicUser([...users.values()].find((u) => u.username === normalizeUsername(username))),
        // Password hash and TOTP secret, for the login code only.
        credentials: (id) => {
            const u = users.get(id);
            return u && id !== OWNER_USER ? { passwordHash: u.passwordHash, totpSecret: u.totpSecret } : null;
        },
        usernameProblem,
        createUser,
        setPassword,
        setTotp,
        setStatus,
        setAvatar,
        removeUser,
        renameOwner,
        // memberships
        membershipsOf: (userId) => memberships.filter((m) => m.userId === userId).map((m) => ({ ...m })),
        membersOf: (workspaceId) => memberships.filter((m) => m.workspaceId === workspaceId).map((m) => ({ ...m })),
        setMembership,
        removeMembership,
        roleOf,
    };
}

const roleAtLeast = (role, wanted) => Boolean(role) && (ROLE_RANK[role] || 0) >= (ROLE_RANK[wanted] || 99);

// Profile picture links: https only (the dashboard runs on a trusted origin
// and must not load mixed or local content), no credentials in the link, no
// spaces or control characters, at most AVATAR_MAX characters. null when
// fine, else the error code.
const AVATAR_MAX = 512;
function avatarUrlProblem(value) {
    if (value === '' || value === null || value === undefined) return null;
    if (typeof value !== 'string' || value.length > AVATAR_MAX || /[\s\u0000-\u001f\u007f]/.test(value)) return 'user.avatar';
    let u;
    try {
        u = new URL(value);
    } catch {
        return 'user.avatar';
    }
    if (u.protocol !== 'https:' || u.username || u.password || !u.hostname) return 'user.avatar';
    return null;
}
// A stored link, checked again (users.json may be edited by hand).
const avatarOf = (u) => (u && typeof u.avatarUrl === 'string' && u.avatarUrl && !avatarUrlProblem(u.avatarUrl) ? u.avatarUrl : null);

module.exports = { createRegistry, RegistryError, avatarUrlProblem, avatarOf, AVATAR_MAX, normalizeUsername, cleanQuotas, slugOf, roleAtLeast, ROLES, DEFAULT_ROLES, ROLE_RANK, RESERVED, DEFAULT_QUOTAS, QUOTA_LIMITS, USERNAME };
