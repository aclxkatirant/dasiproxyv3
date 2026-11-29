'use strict';

// Multi-user management API: the signed-in user's own view, workspaces,
// members, users, the admin access trail. These routes exist only while
// multiUser.enabled is true (the server answers 404 otherwise) and are
// never callable with an API token.
//
// Who may call what is decided by the route table before a handler runs:
// 'platform' routes by the platform owner only, the others by the role the
// caller has in the workspace named in the path. A handler therefore gets
// ctx.workspaceId already checked, and ctx.rt (the runtime) for workspaces
// other than the default one.
//
// Passwords: a new or reset password arrives once in the request body, is
// checked for strength, hashed with scrypt and dropped. It is never stored,
// logged, written to the audit log or returned.

const { t } = require('../i18n');
const { HttpError, readBody } = require('./http');
const { hashPassword, passwordProblem } = require('./password');
const { RegistryError, ROLES, DEFAULT_ROLES } = require('../workspaces/registry');
const { DEFAULT_WORKSPACE, OWNER_USER, isUserId, isWorkspaceId } = require('../workspaces/ids');
const { exportWorkspace, restoreWorkspace } = require('../workspaces/export');
const { ensurePlatformSecret } = require('../workspaces/migrate');

// RegistryError -> HTTP error with Turkish text.
function mapRegistryError(e) {
    if (!(e instanceof RegistryError)) return e;
    const status = e.code.endsWith('.notFound') ? 404 : e.code === 'user.owner.protected' || e.code.startsWith('workspace.default') ? 409 : 400;
    return new HttpError(status, e.code, t(`errors.${e.code.replace(/\./g, '_')}`, { field: e.field || '' }));
}
const guarded = (fn) => async (ctx) => {
    try {
        return await fn(ctx);
    } catch (e) {
        throw mapRegistryError(e);
    }
};

function createManagement(deps, shared) {
    const { registry, workspaces, auth, log, settings } = deps;
    const { me, secureCookie } = shared;

    const routeCount = (id) => (id === DEFAULT_WORKSPACE ? deps.vhosts.size() : workspaces.get(id) ? workspaces.get(id).vhosts.size() : 0);
    // What a member may know about their workspace.
    const memberView = (w, role) => ({ id: w.id, name: w.name, slug: w.slug, status: w.status, role, quotas: w.quotas, routes: routeCount(w.id) });
    // The platform owner's view adds what only the owner sets.
    const ownerView = (w) => ({ ...memberView(w, 'platform'), portAllowlist: w.portAllowlist, members: registry.membersOf(w.id).length, createdAt: w.createdAt });

    function userOf(id) {
        if (!isUserId(id) || !registry.getUser(id)) throw new HttpError(404, 'user.notFound', t('errors.user_notFound'));
        return registry.getUser(id);
    }
    function strongPassword(password) {
        const problem = passwordProblem(password);
        if (problem) throw new HttpError(400, 'password.weak', t('cli.passwordWeak', { reason: t(problem) }));
        return password;
    }

    const handlers = {
        'GET /api/v1/me': ({ session }) => me(session),
        'GET /api/v1/me/sessions': ({ session }) => ({ sessions: auth.sessionsOf(session.userId, session) }),
        // One's own profile picture: an https link, '' removes it.
        'POST /api/v1/me/avatar': async ({ req, session }) => {
            const body = await readBody(req);
            if (typeof body.url !== 'string') throw new HttpError(400, 'user.avatar', t('errors.user_avatar'));
            registry.setAvatar(session.userId, body.url.trim());
            return me(session);
        },
        // "Log out everywhere": ends every session of this user, this one included.
        'POST /api/v1/me/logout-all': ({ req, res, session }) => {
            const ended = auth.destroyUser(session.userId);
            res.setHeader('Set-Cookie', auth.clearCookieHeader({ secure: secureCookie(req) }));
            return { success: true, ended };
        },

        // A user sees their own workspaces and nothing about the others
        // (no ids, no names, no count).
        'GET /api/v1/workspaces': ({ session }) => {
            if (session.userId === OWNER_USER) return { workspaces: registry.listWorkspaces().map(ownerView) };
            return {
                workspaces: registry
                    .membershipsOf(session.userId)
                    .map((m) => [registry.getWorkspace(m.workspaceId), m.role])
                    .filter(([w]) => w)
                    .map(([w, role]) => memberView(w, role)),
            };
        },
        'POST /api/v1/workspaces': async ({ req }) => {
            const body = await readBody(req);
            const ws = registry.createWorkspace({ name: body.name, quotas: body.quotas, portAllowlist: body.portAllowlist });
            ensurePlatformSecret(settings);
            workspaces.sync();
            log.info('[WORKSPACE] created', ws.id);
            return { success: true, workspace: ownerView(ws) };
        },
        'GET /api/v1/workspaces/{id}': ({ workspaceId, role }) => {
            const w = registry.getWorkspace(workspaceId);
            return { workspace: role === 'platform' ? ownerView(w) : memberView(w, role) };
        },
        'POST /api/v1/workspaces/{id}/update': async ({ req, workspaceId }) => {
            const body = await readBody(req);
            const patch = {};
            for (const k of ['name', 'status', 'quotas', 'portAllowlist']) if (body[k] !== undefined) patch[k] = body[k];
            const ws = registry.updateWorkspace(workspaceId, patch);
            workspaces.sync();
            return { success: true, workspace: ownerView(ws) };
        },
        // Deleting needs an empty workspace (no routes); with a passphrase
        // the answer carries a final encrypted export.
        'POST /api/v1/workspaces/{id}/delete': async ({ req, workspaceId, rt, role }) => {
            const body = await readBody(req);
            if (workspaceId === DEFAULT_WORKSPACE || !rt) throw new HttpError(409, 'workspace.default', t('errors.workspace_default'));
            if (rt.vhosts.size() > 0) throw new HttpError(409, 'workspace.hasRoutes', t('errors.workspace_hasRoutes'));
            let exported = null;
            if (body.passphrase !== undefined) {
                try {
                    exported = exportWorkspace(rt, body.passphrase, { includeSecrets: role === 'platform' });
                } catch (e) {
                    if (e.code === 'export.passphrase') throw new HttpError(400, e.code, t('errors.export_passphrase'));
                    throw e;
                }
            }
            registry.removeWorkspace(workspaceId);
            await workspaces.destroy(workspaceId);
            if (deps.microcache) deps.microcache.forgetOwner(workspaceId);
            log.info('[WORKSPACE] deleted', workspaceId);
            return { success: true, ...(exported ? { export: exported } : {}) };
        },
        'POST /api/v1/workspaces/{id}/export': async ({ req, rt, role }) => {
            const body = await readBody(req);
            if (!rt) throw new HttpError(409, 'workspace.default', t('errors.workspace_default'));
            try {
                return { success: true, export: exportWorkspace(rt, body.passphrase, { includeSecrets: role === 'platform' }) };
            } catch (e) {
                if (e.code === 'export.passphrase') throw new HttpError(400, e.code, t('errors.export_passphrase'));
                throw e;
            }
        },

        // Restores settings, secrets, bans and rules from an export into this
        // workspace. Routes are returned for the platform owner to assign.
        'POST /api/v1/workspaces/{id}/import': async ({ req, rt }) => {
            const body = await readBody(req);
            if (!rt) throw new HttpError(409, 'workspace.default', t('errors.workspace_default'));
            try {
                return { success: true, restored: restoreWorkspace(rt, String(body.export || ''), body.passphrase) };
            } catch (e) {
                if (e.code === 'export.invalid' || e.code === 'export.decrypt') throw new HttpError(400, e.code, t('errors.export_invalid'));
                throw e;
            }
        },

        // ---- members (workspace owner or platform owner)
        // In the default workspace the platform owner is listed first, as its
        // owner, locked: nobody can change, disable or remove that row.
        'GET /api/v1/workspaces/{id}/members': ({ workspaceId }) => {
            const isDefault = workspaceId === DEFAULT_WORKSPACE;
            const owner = registry.getUser(OWNER_USER);
            return {
                roles: isDefault ? DEFAULT_ROLES : ROLES,
                members: [
                    ...(isDefault ? [{ username: owner.username, role: 'owner', status: 'active', twoFactor: Boolean(settings && settings.get().totpSecret), locked: true }] : []),
                    ...registry
                        .membersOf(workspaceId)
                        .map((m) => [registry.getUser(m.userId), m.role])
                        .filter(([u]) => u)
                        .map(([u, role]) => ({ username: u.username, role, status: u.status, twoFactor: u.twoFactor })),
                ],
            };
        },
        'POST /api/v1/workspaces/{id}/members/set': async ({ req, workspaceId }) => {
            const body = await readBody(req);
            const user = registry.findUser(String(body.username || ''));
            // One answer for "no such user" whoever asks.
            if (!user || user.id === OWNER_USER) throw new HttpError(404, 'user.notFound', t('errors.user_notFound'));
            registry.setMembership(user.id, workspaceId, body.role);
            return { success: true };
        },
        'POST /api/v1/workspaces/{id}/members/remove': async ({ req, workspaceId }) => {
            const body = await readBody(req);
            const user = registry.findUser(String(body.username || ''));
            if (!user) throw new HttpError(404, 'membership.notFound', t('errors.membership_notFound'));
            if (user.id === OWNER_USER) throw new HttpError(409, 'user.owner.protected', t('errors.user_owner_protected'));
            registry.removeMembership(user.id, workspaceId);
            // Their open sessions keep working for other workspaces only: roles are read per request.
            return { success: true };
        },
        // The append-only trail of platform-owner access to this workspace.
        'GET /api/v1/workspaces/{id}/admin-access': ({ url, rt }) => ({ entries: rt ? rt.adminAccess.recent(Math.min(500, Math.max(1, parseInt(url.searchParams.get('limit'), 10) || 100))) : [] }),

        // ---- users (platform owner)
        'GET /api/v1/users': () => ({
            roles: ROLES,
            users: registry.listUsers().map((u) => ({
                ...u,
                memberships: registry
                    .membershipsOf(u.id)
                    .map((m) => [registry.getWorkspace(m.workspaceId), m.role])
                    .filter(([w]) => w)
                    .map(([w, role]) => ({ workspaceId: w.id, name: w.name, role })),
            })),
        }),
        // Live validation for the "add user" dialog.
        'GET /api/v1/users/check': ({ url }) => {
            const problem = registry.usernameProblem(String(url.searchParams.get('username') || ''));
            return { ok: !problem, ...(problem ? { code: problem, error: t(`errors.${problem.replace(/\./g, '_')}`) } : {}) };
        },
        // The password was generated in the owner's browser and is seen here
        // exactly once.
        'POST /api/v1/users': async ({ req }) => {
            const body = await readBody(req);
            const problem = registry.usernameProblem(body.username);
            if (problem) throw new HttpError(400, problem, t(`errors.${problem.replace(/\./g, '_')}`));
            const wantsMembership = body.workspaceId !== undefined && body.workspaceId !== null && body.workspaceId !== '';
            if (wantsMembership) {
                if (!isWorkspaceId(body.workspaceId) || !registry.getWorkspace(body.workspaceId)) throw new HttpError(404, 'workspace.notFound', t('errors.workspace_notFound'));
                if (!ROLES.includes(body.role)) throw new HttpError(400, 'membership.role', t('errors.membership_role'));
                // Checked before the account is made, so a refused role leaves no user behind.
                if (body.workspaceId === DEFAULT_WORKSPACE && !DEFAULT_ROLES.includes(body.role)) throw new HttpError(409, 'workspace.default.role', t('errors.workspace_default_role'));
            }
            const passwordHash = await hashPassword(strongPassword(body.password));
            const user = registry.createUser({ username: body.username, passwordHash, mustChangePassword: true });
            if (wantsMembership) registry.setMembership(user.id, body.workspaceId, body.role);
            log.info('[USER] created', user.username);
            return { success: true, user };
        },
        'POST /api/v1/users/status': async ({ req }) => {
            const body = await readBody(req);
            const user = userOf(body.id);
            registry.setStatus(user.id, body.status);
            if (body.status === 'disabled') auth.destroyUser(user.id);
            return { success: true, user: registry.getUser(user.id) };
        },
        'POST /api/v1/users/reset-password': async ({ req }) => {
            const body = await readBody(req);
            const user = userOf(body.id);
            if (user.id === OWNER_USER) throw new HttpError(409, 'user.owner.protected', t('errors.user_owner_protected'));
            registry.setPassword(user.id, await hashPassword(strongPassword(body.password)), { mustChangePassword: true });
            auth.destroyUser(user.id);
            log.info('[USER] password reset', user.username);
            return { success: true };
        },
        'POST /api/v1/users/delete': async ({ req }) => {
            const body = await readBody(req);
            const user = userOf(body.id);
            registry.removeUser(user.id);
            auth.destroyUser(user.id);
            return { success: true };
        },

        // Platform audit log plus the admin access entries of every workspace.
        'GET /api/v1/platform/audit': ({ url }) => {
            const limit = Math.min(500, Math.max(1, parseInt(url.searchParams.get('limit'), 10) || 100));
            const access = [];
            for (const rt of workspaces.list()) for (const e of rt.adminAccess.recent(limit)) access.push({ ...e, workspace: { id: rt.id, name: rt.meta.name } });
            access.sort((a, b) => (a.time < b.time ? 1 : -1));
            return { audit: deps.audit.recent(limit), adminAccess: access.slice(0, limit) };
        },
    };
    for (const k of Object.keys(handlers)) handlers[k] = guarded(handlers[k]);
    return handlers;
}

module.exports = { createManagement, mapRegistryError };
