'use strict';

// Rule set storage with versions. Every change validates the whole set,
// creates a new version (author, time, diff summary) and keeps the last 50
// for rollback. Files in the data directory:
//   rules.json          { version, rules, builtinPriority }
//   rules-history.json  [{ version, time, author, summary, rules, builtinPriority }]
// Writes are atomic; admin changes are rare, so they are synchronous.

const fs = require('fs');
const { writeFileAtomicSync } = require('../util/atomic-write');
const { validateRule, RuleError, LIMITS } = require('./schema');
const { DEFAULT_PRIORITY } = require('./builtin');

const KEEP_VERSIONS = 50;
const BUILTIN_IDS = Object.keys(DEFAULT_PRIORITY);

function readJson(file) {
    try {
        return JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (e) {
        if (e.code === 'ENOENT') return undefined;
        throw e;
    }
}

function createRuleStore({ file, historyFile, log, validateOptions = () => ({}), now = () => Date.now(), maxRules = LIMITS.maxRules }) {
    let state = { version: 0, rules: [], builtinPriority: {} };
    let history = [];

    // Validates a whole candidate set; returns the clean state or throws.
    function clean(rules, builtinPriority) {
        if (!Array.isArray(rules)) throw new RuleError('rule.set', 'rules');
        if (rules.length > (typeof maxRules === 'function' ? maxRules() : maxRules)) throw new RuleError('rule.set.tooMany', 'rules');
        const opts = validateOptions();
        const seen = new Set();
        const out = rules.map((r, i) => {
            let v;
            try {
                v = validateRule(r, opts);
            } catch (e) {
                if (e instanceof RuleError) e.path = `rules[${i}].${e.path}`;
                throw e;
            }
            if (seen.has(v.id)) throw new RuleError('rule.id.duplicate', `rules[${i}].id`);
            seen.add(v.id);
            return v;
        });
        // Only the known built-in ids are read, by constant name.
        const given = builtinPriority && typeof builtinPriority === 'object' ? builtinPriority : {};
        for (const id of Object.keys(given)) if (!BUILTIN_IDS.includes(id)) throw new RuleError('rule.builtin', 'builtinPriority');
        const prio = {};
        for (const id of BUILTIN_IDS) {
            if (!Object.prototype.hasOwnProperty.call(given, id)) continue;
            const p = given[id];
            if (!Number.isInteger(p) || p < 0 || p > 100000) throw new RuleError('rule.builtin', 'builtinPriority');
            prio[id] = p;
        }
        return { rules: out, builtinPriority: prio };
    }

    function load() {
        try {
            const raw = readJson(file);
            if (raw === undefined) return false;
            const c = clean(raw.rules || [], raw.builtinPriority || {});
            state = { version: Number.isInteger(raw.version) ? raw.version : 1, ...c };
            const h = readJson(historyFile);
            history = Array.isArray(h) ? h.slice(-KEEP_VERSIONS) : [];
            log.info('[RULES] loaded', state.rules.length, 'rule(s), version', state.version);
            return true;
        } catch (e) {
            // A broken rule file must not take the proxy down or open it up:
            // keep the previous in-memory set.
            log.error('[RULES] rules.json rejected, keeping the current set:', e.message);
            return false;
        }
    }

    function summarize(before, after) {
        const a = new Map(before.rules.map((r) => [r.id, JSON.stringify(r)]));
        const b = new Map(after.rules.map((r) => [r.id, JSON.stringify(r)]));
        const added = [...b.keys()].filter((id) => !a.has(id));
        const removed = [...a.keys()].filter((id) => !b.has(id));
        const changed = [...b.keys()].filter((id) => a.has(id) && a.get(id) !== b.get(id));
        const builtins = JSON.stringify(before.builtinPriority) !== JSON.stringify(after.builtinPriority);
        return { added, removed, changed, builtins };
    }

    function commit(next, author, note) {
        const c = clean(next.rules, next.builtinPriority);
        const diff = summarize(state, c);
        if (!note && !diff.added.length && !diff.removed.length && !diff.changed.length && !diff.builtins) return state;
        const version = state.version + 1;
        const entry = { version, time: new Date(now()).toISOString(), author: String(author || 'system').slice(0, 100), summary: { ...diff, note: note || null }, rules: c.rules, builtinPriority: c.builtinPriority };
        history.push(entry);
        if (history.length > KEEP_VERSIONS) history = history.slice(-KEEP_VERSIONS);
        state = { version, ...c };
        writeFileAtomicSync(file, JSON.stringify(state, null, 2), { mode: 0o600 });
        writeFileAtomicSync(historyFile, JSON.stringify(history), { mode: 0o600 });
        return state;
    }

    const copy = () => ({ rules: state.rules.map((r) => ({ ...r })), builtinPriority: { ...state.builtinPriority } });

    return {
        load,
        get: () => state,
        validate: (rules, builtinPriority) => clean(rules, builtinPriority),
        create(rule, author) {
            const next = copy();
            // Validated alone first, so error paths are relative to the rule.
            const v = validateRule(rule, validateOptions());
            if (next.rules.some((r) => r.id === v.id)) throw new RuleError('rule.id.duplicate', 'id');
            next.rules.push(v);
            return commit(next, author);
        },
        update(id, rule, author) {
            const next = copy();
            const i = next.rules.findIndex((r) => r.id === id);
            if (i < 0) throw new RuleError('rule.notFound', 'id');
            next.rules[i] = validateRule({ ...rule, id }, validateOptions());
            return commit(next, author);
        },
        remove(id, author) {
            const next = copy();
            const i = next.rules.findIndex((r) => r.id === id);
            if (i < 0) throw new RuleError('rule.notFound', 'id');
            next.rules.splice(i, 1);
            return commit(next, author);
        },
        toggle(id, enabled, author) {
            const next = copy();
            const r = next.rules.find((x) => x.id === id);
            if (!r) throw new RuleError('rule.notFound', 'id');
            r.enabled = Boolean(enabled);
            return commit(next, author);
        },
        // order: every rule id and built-in id, first runs first.
        reorder(order, author) {
            if (!Array.isArray(order) || new Set(order).size !== order.length) throw new RuleError('rule.order', 'order');
            const next = copy();
            const known = new Set([...next.rules.map((r) => r.id), ...BUILTIN_IDS]);
            if (order.length !== known.size || !order.every((id) => known.has(id))) throw new RuleError('rule.order', 'order');
            for (const r of next.rules) r.priority = (order.indexOf(r.id) + 1) * 10;
            for (const id of BUILTIN_IDS) next.builtinPriority[id] = (order.indexOf(id) + 1) * 10;
            return commit(next, author);
        },
        versions: () => history.map((h) => ({ version: h.version, time: h.time, author: h.author, summary: h.summary, rules: h.rules.length })).reverse(),
        version: (v) => history.find((h) => h.version === v) || null,
        // Replaces the whole set (config-as-code apply); validated as a whole.
        replace(set, author) {
            return commit({ rules: (set && set.rules) || [], builtinPriority: (set && set.builtinPriority) || {} }, author, 'config apply');
        },
        rollback(v, author) {
            const target = history.find((h) => h.version === v);
            if (!target) throw new RuleError('rule.version.notFound', 'version');
            return commit({ rules: target.rules, builtinPriority: target.builtinPriority }, author, `rollback to ${v}`);
        },
    };
}

module.exports = { createRuleStore, KEEP_VERSIONS };
