'use strict';

// Rule schema: validates and normalises one rule. Everything a rule can
// contain is bounded (counts, lengths) and there are no user-supplied
// regular expressions. Errors carry a stable code and a path; the UI maps
// codes to Turkish text.
//
// { id, name, enabled, mode: 'enforce'|'monitor', priority,
//   scope: { hosts: ['*'] | [glob...] },
//   when: { all: [cond...], any: [cond...] },
//   action: { type, ...params }, stopOnMatch }
// cond: { field, op, value }

const { parseCidr } = require('../security/ip');
const { compileGlob } = require('./glob');
const { CATEGORIES } = require('../security/bots');

const LIMITS = { maxRules: 200, maxConditions: 10, maxString: 256, maxList: 100, maxHosts: 50, maxName: 100 };

class RuleError extends Error {
    constructor(code, path) {
        super(`${code} at ${path}`);
        this.code = code;
        this.path = path;
    }
}

const ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const TOKEN = /^[!#$%&'*+.^_`|~0-9a-z-]{1,64}$/;
const QUERY_NAME = /^[A-Za-z0-9_.[\]-]{1,64}$/;
const TAG = /^[a-z0-9_-]{1,32}$/;
const METHOD = /^[A-Z]{3,10}$/;
const RATE_WINDOWS = { '10s': 10, '1m': 60, '5m': 300 };
// Header names a rule may never set: internals, framing and identity headers.
const UNSETTABLE = new Set([
    '__proto__', 'constructor', 'prototype', 'host', 'content-length', 'transfer-encoding', 'connection', 'upgrade', 'keep-alive', 'te', 'trailer',
    'proxy-authorization', 'proxy-authenticate', 'proxy-connection', 'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-host', 'x-request-id', 'cf-connecting-ip',
    'set-cookie', 'cookie', 'authorization',
]);

const STRING_OPS = ['eq', 'neq', 'in', 'notIn', 'contains', 'startsWith', 'endsWith', 'glob', 'exists'];
const ENUM_OPS = ['eq', 'neq', 'in', 'notIn', 'exists'];
const NUMBER_OPS = ['eq', 'neq', 'gt', 'lt'];
const IP_OPS = ['eq', 'neq', 'in', 'notIn', 'cidr'];

// Field name -> { type, ops }, or null when unknown.
function fieldInfo(field) {
    if (typeof field !== 'string' || field.length > 80) return null;
    if (field === 'host' || field === 'path') return { type: 'string', ops: STRING_OPS };
    if (field === 'method') return { type: 'method', ops: ['eq', 'neq', 'in', 'notIn'] };
    if (field === 'ip') return { type: 'ip', ops: IP_OPS };
    if (field === 'country') return { type: 'country', ops: ENUM_OPS };
    if (field === 'ua.class') return { type: 'uaClass', ops: ENUM_OPS };
    if (field === 'score' || field === 'session.age') return { type: 'number', ops: NUMBER_OPS };
    if (field.startsWith('rate.')) return Object.prototype.hasOwnProperty.call(RATE_WINDOWS, field.slice(5)) ? { type: 'number', ops: NUMBER_OPS } : null;
    if (field.startsWith('header.')) return TOKEN.test(field.slice(7)) && !['__proto__', 'constructor', 'prototype'].includes(field.slice(7)) ? { type: 'string', ops: STRING_OPS } : null;
    if (field.startsWith('query.')) return QUERY_NAME.test(field.slice(6)) ? { type: 'string', ops: STRING_OPS } : null;
    return null;
}

function str(v, path, max = LIMITS.maxString) {
    if (typeof v !== 'string' || v.length === 0 || v.length > max || /[\u0000-\u001f\u007f]/.test(v)) throw new RuleError('rule.string', path);
    return v;
}

function validateValue(info, op, value, path) {
    if (op === 'exists') {
        if (typeof value !== 'boolean') throw new RuleError('rule.value.boolean', path);
        return value;
    }
    const one = (v, p) => {
        if (info.type === 'number') {
            if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 1e12) throw new RuleError('rule.value.number', p);
            return v;
        }
        const s = str(v, p);
        if (info.type === 'method' && !METHOD.test(s)) throw new RuleError('rule.value.method', p);
        if (info.type === 'country' && !/^[A-Za-z0-9]{2}$/.test(s)) throw new RuleError('rule.value.country', p);
        if (info.type === 'uaClass' && !CATEGORIES.includes(s)) throw new RuleError('rule.value.uaClass', p);
        if (info.type === 'ip' || op === 'cidr') {
            const c = parseCidr(s);
            if (!c || (op !== 'cidr' && s.includes('/'))) throw new RuleError('rule.value.ip', p);
            return op === 'cidr' ? `${c.ip}/${c.prefix}` : c.ip;
        }
        if (op === 'glob') {
            try {
                compileGlob(s);
            } catch {
                throw new RuleError('rule.value.glob', p);
            }
        }
        return info.type === 'country' ? s.toUpperCase() : s;
    };
    const wantsList = op === 'in' || op === 'notIn' || (op === 'cidr' && Array.isArray(value));
    if (wantsList) {
        if (!Array.isArray(value) || value.length === 0 || value.length > LIMITS.maxList) throw new RuleError('rule.value.list', path);
        return value.map((v, i) => one(v, `${path}[${i}]`));
    }
    if (Array.isArray(value)) throw new RuleError('rule.value.scalar', path);
    return one(value, path);
}

function validateCondition(c, path) {
    if (!c || typeof c !== 'object' || Array.isArray(c)) throw new RuleError('rule.condition', path);
    const info = fieldInfo(c.field);
    if (!info) throw new RuleError('rule.field', `${path}.field`);
    if (!info.ops.includes(c.op)) throw new RuleError('rule.op', `${path}.op`);
    return { field: c.field, op: c.op, value: validateValue(info, c.op, c.value, `${path}.value`) };
}

const BLOCK_STATUSES = [400, 401, 403, 404, 410, 429, 451, 503];
const REDIRECT_STATUSES = [301, 302, 307, 308];
const ACTION_TYPES = ['allow', 'block', 'drop', 'rate_limit', 'tag', 'redirect', 'set_header', 'route', 'log'];
// Actions that end rule evaluation by themselves.
const TERMINAL = new Set(['allow', 'block', 'drop', 'redirect']);

function int(v, min, max, path) {
    if (!Number.isInteger(v) || v < min || v > max) throw new RuleError('rule.number', path);
    return v;
}

// ownsHost (workspace rules only): a host the rule may name; a `route`
// target outside the workspace is refused.
function validateAction(a, path, { messageKeys = [], normalizeHost = (h) => h, ownsHost = null } = {}) {
    if (!a || typeof a !== 'object' || Array.isArray(a) || !ACTION_TYPES.includes(a.type)) throw new RuleError('rule.action.type', `${path}.type`);
    switch (a.type) {
        case 'allow':
        case 'drop':
        case 'log':
            return { type: a.type };
        case 'block': {
            const status = a.status === undefined ? 403 : a.status;
            if (!BLOCK_STATUSES.includes(status)) throw new RuleError('rule.action.status', `${path}.status`);
            const out = { type: 'block', status };
            if (a.message !== undefined) {
                if (!messageKeys.includes(a.message)) throw new RuleError('rule.action.message', `${path}.message`);
                out.message = a.message;
            }
            return out;
        }
        case 'rate_limit': {
            if (!['ip', 'ip+host', 'ip+path'].includes(a.key)) throw new RuleError('rule.action.key', `${path}.key`);
            return { type: 'rate_limit', key: a.key, limit: int(a.limit, 1, 1000000, `${path}.limit`), window: int(a.window, 1, 3600, `${path}.window`) };
        }
        case 'tag':
            if (typeof a.tag !== 'string' || !TAG.test(a.tag)) throw new RuleError('rule.action.tag', `${path}.tag`);
            return { type: 'tag', tag: a.tag };
        case 'redirect': {
            const status = a.status === undefined ? 302 : a.status;
            if (!REDIRECT_STATUSES.includes(status)) throw new RuleError('rule.action.status', `${path}.status`);
            const loc = str(a.location, `${path}.location`, 512);
            let okLoc = loc.startsWith('/') && !loc.startsWith('//') && !loc.includes('\\');
            if (!okLoc) {
                try {
                    okLoc = new URL(loc).protocol === 'https:';
                } catch {
                    okLoc = false;
                }
            }
            if (!okLoc) throw new RuleError('rule.action.location', `${path}.location`);
            return { type: 'redirect', status, location: loc };
        }
        case 'set_header': {
            if (a.target !== 'request' && a.target !== 'response') throw new RuleError('rule.action.target', `${path}.target`);
            const name = typeof a.name === 'string' ? a.name.toLowerCase() : '';
            if (!TOKEN.test(name) || UNSETTABLE.has(name)) throw new RuleError('rule.action.header', `${path}.name`);
            return { type: 'set_header', target: a.target, name, value: str(a.value, `${path}.value`, 512) };
        }
        case 'route': {
            const to = normalizeHost(a.to);
            if (!to || (ownsHost && !ownsHost(to))) throw new RuleError('rule.action.route', `${path}.to`);
            return { type: 'route', to };
        }
        default:
            throw new RuleError('rule.action.type', `${path}.type`);
    }
}

// Returns a clean copy of the rule or throws RuleError.
function validateRule(raw, opts = {}) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new RuleError('rule.object', 'rule');
    if (typeof raw.id !== 'string' || !ID.test(raw.id)) throw new RuleError('rule.id', 'id');
    const name = str(raw.name, 'name', LIMITS.maxName);
    const enabled = raw.enabled === undefined ? true : raw.enabled;
    if (typeof enabled !== 'boolean') throw new RuleError('rule.boolean', 'enabled');
    // New rules observe first: monitor is the default mode.
    const mode = raw.mode === undefined ? 'monitor' : raw.mode;
    if (mode !== 'enforce' && mode !== 'monitor') throw new RuleError('rule.mode', 'mode');
    const priority = raw.priority === undefined ? 1000 : int(raw.priority, 0, 100000, 'priority');
    const stopOnMatch = raw.stopOnMatch === undefined ? false : raw.stopOnMatch;
    if (typeof stopOnMatch !== 'boolean') throw new RuleError('rule.boolean', 'stopOnMatch');

    let hosts = ['*'];
    if (raw.scope !== undefined) {
        const h = raw.scope && raw.scope.hosts;
        if (!Array.isArray(h) || h.length === 0 || h.length > LIMITS.maxHosts) throw new RuleError('rule.scope', 'scope.hosts');
        hosts = h.map((x, i) => {
            const s = str(x, `scope.hosts[${i}]`, 253).toLowerCase();
            if (!/^[a-z0-9*?.-]+$/.test(s)) throw new RuleError('rule.scope', `scope.hosts[${i}]`);
            // A workspace rule may name '*' (every host of the workspace) or
            // hosts the workspace owns; no patterns that could reach further.
            if (opts.ownsHost && s !== '*' && !opts.ownsHost(s)) throw new RuleError('rule.scope.foreign', `scope.hosts[${i}]`);
            return s;
        });
    }

    const when = raw.when;
    if (!when || typeof when !== 'object' || Array.isArray(when)) throw new RuleError('rule.when', 'when');
    const out = {};
    let count = 0;
    for (const group of ['all', 'any']) {
        if (when[group] === undefined) continue;
        if (!Array.isArray(when[group]) || when[group].length === 0) throw new RuleError('rule.when', `when.${group}`);
        out[group] = when[group].map((c, i) => validateCondition(c, `when.${group}[${i}]`));
        count += out[group].length;
    }
    if (count === 0) throw new RuleError('rule.when', 'when');
    if (count > LIMITS.maxConditions) throw new RuleError('rule.when.tooMany', 'when');
    for (const k of Object.keys(when)) if (k !== 'all' && k !== 'any') throw new RuleError('rule.when', `when.${k}`);

    return { id: raw.id, name, enabled, mode, priority, scope: { hosts }, when: out, action: validateAction(raw.action, 'action', opts), stopOnMatch };
}

module.exports = { validateRule, validateAction, fieldInfo, RuleError, LIMITS, RATE_WINDOWS, TERMINAL, ACTION_TYPES, BLOCK_STATUSES };
