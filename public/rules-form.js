'use strict';

// Pure helpers of the Kural Motoru page: no DOM, so they run in the browser
// (as window.RulesForm) and under node:test. They convert between a rule
// (API shape) and the flat editor state, and compute list orders and diffs.

(function (root, factory) {
    if (typeof module === 'object' && module.exports) module.exports = factory();
    else root.RulesForm = factory();
})(typeof self !== 'undefined' ? self : this, () => {
    const STRING_OPS = ['eq', 'neq', 'in', 'notIn', 'contains', 'startsWith', 'endsWith', 'glob', 'exists'];
    const ENUM_OPS = ['eq', 'neq', 'in', 'notIn', 'exists'];
    const NUMBER_OPS = ['eq', 'neq', 'gt', 'lt'];
    // Editor field kinds; "header" and "query" take a name.
    const FIELDS = [
        { kind: 'path', type: 'string', ops: STRING_OPS },
        { kind: 'host', type: 'string', ops: STRING_OPS },
        { kind: 'method', type: 'method', ops: ['eq', 'neq', 'in', 'notIn'] },
        { kind: 'ip', type: 'ip', ops: ['eq', 'neq', 'in', 'notIn', 'cidr'] },
        { kind: 'country', type: 'country', ops: ENUM_OPS },
        { kind: 'ua.class', type: 'uaClass', ops: ENUM_OPS },
        { kind: 'header', type: 'string', ops: STRING_OPS, named: true },
        { kind: 'query', type: 'string', ops: STRING_OPS, named: true },
        { kind: 'rate.10s', type: 'number', ops: NUMBER_OPS },
        { kind: 'rate.1m', type: 'number', ops: NUMBER_OPS },
        { kind: 'rate.5m', type: 'number', ops: NUMBER_OPS },
        { kind: 'session.age', type: 'number', ops: NUMBER_OPS },
        { kind: 'score', type: 'number', ops: NUMBER_OPS },
    ];
    const ACTIONS = ['block', 'allow', 'drop', 'rate_limit', 'redirect', 'set_header', 'route', 'tag', 'log'];
    const UA_CLASSES = ['ai-training', 'ai-search', 'seo-tools', 'search-engines'];
    const LIST_OPS = ['in', 'notIn'];

    const fieldDef = (kind) => FIELDS.find((f) => f.kind === kind) || FIELDS[0];

    // "header.x-api" -> { kind: 'header', name: 'x-api' }
    function splitField(field) {
        if (typeof field === 'string') {
            if (field.startsWith('header.')) return { kind: 'header', name: field.slice(7) };
            if (field.startsWith('query.')) return { kind: 'query', name: field.slice(6) };
        }
        return { kind: field, name: '' };
    }
    const joinField = (row) => (fieldDef(row.kind).named ? `${row.kind}.${row.name.trim()}` : row.kind);

    // Editor text -> condition value for the API.
    function parseValue(kind, op, text) {
        const def = fieldDef(kind);
        if (op === 'exists') return text === 'true' || text === true;
        const one = (s) => (def.type === 'number' ? Number(s) : s);
        if (LIST_OPS.includes(op) || (op === 'cidr' && String(text).includes(','))) {
            return String(text)
                .split(',')
                .map((s) => s.trim())
                .filter(Boolean)
                .map(one);
        }
        return one(String(text).trim());
    }
    const showValue = (v) => (Array.isArray(v) ? v.join(', ') : String(v));

    function emptyState() {
        return {
            id: '',
            name: '',
            enabled: true,
            mode: 'monitor',
            priority: 1000,
            hosts: '*',
            stopOnMatch: false,
            all: [{ kind: 'path', name: '', op: 'startsWith', value: '/' }],
            any: [],
            action: { type: 'block', status: 403, message: '', key: 'ip', limit: 60, window: 60, tag: '', location: '', target: 'response', name: '', value: '', to: '' },
        };
    }

    // Rule (API shape) -> flat editor state.
    function toState(rule) {
        const s = emptyState();
        const rows = (list) => (list || []).map((c) => ({ ...splitField(c.field), op: c.op, value: showValue(c.value) }));
        Object.assign(s, { id: rule.id, name: rule.name, enabled: rule.enabled !== false, mode: rule.mode || 'monitor', priority: rule.priority === undefined ? 1000 : rule.priority, stopOnMatch: Boolean(rule.stopOnMatch) });
        s.hosts = ((rule.scope && rule.scope.hosts) || ['*']).join(', ');
        s.all = rows(rule.when && rule.when.all);
        s.any = rows(rule.when && rule.when.any);
        s.action = { ...s.action, ...rule.action };
        if (rule.action && rule.action.message === undefined) s.action.message = '';
        return s;
    }

    // Editor state -> rule for the API (only the parameters of the chosen action).
    function toRule(s) {
        const conds = (rows) => rows.map((r) => ({ field: joinField(r), op: r.op, value: parseValue(r.kind, r.op, r.value) }));
        const a = s.action;
        const action = { type: a.type };
        if (a.type === 'block') {
            action.status = Number(a.status);
            if (a.message) action.message = a.message;
        } else if (a.type === 'rate_limit') Object.assign(action, { key: a.key, limit: Number(a.limit), window: Number(a.window) });
        else if (a.type === 'tag') action.tag = a.tag.trim();
        else if (a.type === 'redirect') Object.assign(action, { status: Number(a.status) || 302, location: a.location.trim() });
        else if (a.type === 'set_header') Object.assign(action, { target: a.target, name: a.name.trim(), value: a.value });
        else if (a.type === 'route') action.to = a.to.trim();
        const when = {};
        if (s.all.length) when.all = conds(s.all);
        if (s.any.length) when.any = conds(s.any);
        return {
            id: s.id.trim(),
            name: s.name.trim(),
            enabled: s.enabled,
            mode: s.mode,
            priority: Number(s.priority),
            scope: { hosts: s.hosts.split(',').map((h) => h.trim()).filter(Boolean) },
            when,
            action,
            stopOnMatch: s.stopOnMatch,
        };
    }

    // Rule name -> id: Turkish letters to ASCII, everything else to dashes.
    function slug(name) {
        const map = { ç: 'c', ğ: 'g', ı: 'i', İ: 'i', ö: 'o', ş: 's', ü: 'u', Ç: 'c', Ğ: 'g', Ö: 'o', Ş: 's', Ü: 'u' }; // lint-allow
        const s = String(name)
            .replace(/[çğıİöşüÇĞÖŞÜ]/g, (c) => map[c]) // lint-allow
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, '-')
            .replace(/^-+|-+$/g, '')
            .slice(0, 48);
        return s || 'kural';
    }
    function uniqueId(base, taken) {
        if (!taken.includes(base)) return base;
        for (let i = 2; i < 1000; i++) if (!taken.includes(`${base}-${i}`)) return `${base}-${i}`;
        return `${base}-${Date.now()}`;
    }

    // One merged, ordered list of built-ins and user rules.
    function mergedList(view) {
        const items = [...view.builtins.map((b) => ({ ...b, builtin: true })), ...view.rules.map((r) => ({ ...r, builtin: false }))];
        return items.sort((a, b) => a.priority - b.priority || (a.id < b.id ? -1 : 1));
    }
    // New id order after moving one item by delta positions (clamped).
    function move(order, id, delta) {
        const from = order.indexOf(id);
        if (from < 0) return order.slice();
        const to = Math.max(0, Math.min(order.length - 1, from + delta));
        const out = order.slice();
        out.splice(from, 1);
        out.splice(to, 0, id);
        return out;
    }
    // New id order after dropping `id` before `beforeId` (null = at the end).
    function dropBefore(order, id, beforeId) {
        if (id === beforeId) return order.slice();
        const out = order.filter((x) => x !== id);
        const at = beforeId === null ? out.length : out.indexOf(beforeId);
        out.splice(at < 0 ? out.length : at, 0, id);
        return out;
    }

    // Differences between two rule lists, for the version drawer.
    function diffRules(before, after) {
        const a = new Map(before.map((r) => [r.id, r]));
        const b = new Map(after.map((r) => [r.id, r]));
        const out = [];
        for (const [id, r] of b) {
            if (!a.has(id)) out.push({ id, change: 'added', after: r });
            else if (JSON.stringify(a.get(id)) !== JSON.stringify(r)) {
                const fields = ['name', 'enabled', 'mode', 'priority', 'scope', 'when', 'action', 'stopOnMatch'].filter((k) => JSON.stringify(a.get(id)[k]) !== JSON.stringify(r[k]));
                out.push({ id, change: 'changed', fields, before: a.get(id), after: r });
            }
        }
        for (const [id, r] of a) if (!b.has(id)) out.push({ id, change: 'removed', before: r });
        return out;
    }

    return { FIELDS, ACTIONS, UA_CLASSES, fieldDef, splitField, joinField, parseValue, emptyState, toState, toRule, slug, uniqueId, mergedList, move, dropBefore, diffRules };
});
