'use strict';

// Automatic attack mode ("Saldiri Modu"). A state machine fed every few
// seconds with traffic samples:
//
//   normal -> elevated -> attack -> recovering -> normal
//
// Inputs, each compared with an EWMA baseline learnt while the state is
// normal: requests/s, unique IPs/s, new sessions/s; and absolute ratios:
// block ratio, upstream 5xx ratio, event-loop delay. A sample is "hot" when
// any input passes its threshold. Hysteresis: a state is held for at least
// minStateSeconds, escalation needs consecutive hot samples, recovery needs
// calmSeconds without a hot sample. Manual override (on/off) wins over the
// automatic logic until it is cleared.
//
// The machine itself has no side effects: transitions are reported through
// onTransition(from, to, info). Effects (stricter limits, Cloudflare
// security level, notifications) are applied by the caller.

const DEFAULTS = {
    enabled: false, // automatic detection; manual on/off works regardless
    sampleSeconds: 5,
    minStateSeconds: 60,
    calmSeconds: 300,
    hotSamplesToElevate: 2,
    hotSamplesToAttack: 3,
    baselineHalfLifeMinutes: 30,
    thresholds: {
        rpsFactor: 4, // requests/s above baseline x factor
        rpsMin: 50, // ...and above this absolute floor
        uniqueIpFactor: 4,
        uniqueIpMin: 30,
        newSessionFactor: 5,
        newSessionMin: 20,
        blockRatio: 0.5,
        upstream5xxRatio: 0.3,
        eventLoopDelayMs: 200,
    },
    effects: {
        rateLimitFactor: 0.5, // multiply the per-client limit
        strictBots: true, // block AI and SEO crawlers while active
        scoreThresholdFactor: 0.6, // multiply score policy thresholds
        shortKeepAlive: true, // close keep-alive for blocked clients
        dropBanned: true, // destroy sockets of banned clients without an answer
        cloudflareUnderAttack: false, // set Cloudflare security level "under_attack"
    },
};
const STATES = ['normal', 'elevated', 'attack', 'recovering'];
const ACTIVE = new Set(['attack', 'recovering']);

function merge(raw) {
    const r = raw && typeof raw === 'object' ? raw : {};
    return {
        ...DEFAULTS,
        ...Object.fromEntries(Object.entries(r).filter(([k]) => k !== 'thresholds' && k !== 'effects' && k in DEFAULTS)),
        thresholds: { ...DEFAULTS.thresholds, ...(r.thresholds && typeof r.thresholds === 'object' ? r.thresholds : {}) },
        effects: { ...DEFAULTS.effects, ...(r.effects && typeof r.effects === 'object' ? r.effects : {}) },
    };
}

function createAttackMode({ getSettings, onTransition, now = () => Date.now(), historySize = 50 }) {
    let state = 'normal';
    let since = now();
    let hotStreak = 0;
    let lastHot = 0;
    let override = null; // null | 'on' | 'off'
    let lastReasons = [];
    let peak = { rps: 0, uniqueIps: 0, blockRatio: 0 };
    const baseline = { rps: null, uniqueIps: null, newSessions: null };
    const history = [];
    let cacheRaw;
    let cache = merge(undefined);
    function settings() {
        const raw = getSettings().attackMode;
        if (raw !== cacheRaw) {
            cacheRaw = raw;
            cache = merge(raw);
        }
        return cache;
    }

    function go(to, info) {
        if (to === state) return;
        const from = state;
        state = to;
        since = now();
        if (to === 'normal') peak = { rps: 0, uniqueIps: 0, blockRatio: 0 };
        const entry = { time: since, from, to, reasons: info.reasons || [], manual: Boolean(info.manual), peak: { ...peak } };
        history.push(entry);
        if (history.length > historySize) history.shift();
        if (onTransition) onTransition(from, to, entry);
    }

    function learn(key, value, s, dtMs) {
        if (!Number.isFinite(value)) return;
        if (baseline[key] === null) {
            baseline[key] = value;
            return;
        }
        const a = 1 - Math.pow(0.5, dtMs / (s.baselineHalfLifeMinutes * 60000));
        baseline[key] += a * (value - baseline[key]);
    }

    // Which inputs are hot in this sample.
    function hotReasons(m, s) {
        const th = s.thresholds;
        const out = [];
        const over = (v, base, factor, min) => Number.isFinite(v) && v >= min && (base === null || v > base * factor);
        if (over(m.rps, baseline.rps, th.rpsFactor, th.rpsMin)) out.push('rps');
        if (over(m.uniqueIps, baseline.uniqueIps, th.uniqueIpFactor, th.uniqueIpMin)) out.push('uniqueIps');
        if (over(m.newSessions, baseline.newSessions, th.newSessionFactor, th.newSessionMin)) out.push('newSessions');
        if (m.rps >= th.rpsMin / 5 && m.blockRatio >= th.blockRatio) out.push('blockRatio');
        if (m.rps >= th.rpsMin / 5 && m.upstream5xxRatio >= th.upstream5xxRatio) out.push('upstream5xx');
        if (m.eventLoopDelayMs >= th.eventLoopDelayMs) out.push('eventLoop');
        return out;
    }

    // One traffic sample: { rps, uniqueIps, newSessions, blockRatio,
    // upstream5xxRatio, eventLoopDelayMs }.
    function sample(m) {
        const s = settings();
        const t = now();
        peak = { rps: Math.max(peak.rps, m.rps || 0), uniqueIps: Math.max(peak.uniqueIps, m.uniqueIps || 0), blockRatio: Math.max(peak.blockRatio, m.blockRatio || 0) };
        if (override) return state;
        if (!s.enabled) {
            if (state !== 'normal') go('normal', { reasons: ['disabled'] });
            return state;
        }
        const reasons = hotReasons(m, s);
        const hot = reasons.length > 0;
        if (hot) {
            hotStreak++;
            lastHot = t;
            lastReasons = reasons;
        } else {
            hotStreak = 0;
            // Learn the baseline only from calm traffic in the normal state.
            if (state === 'normal') {
                const dt = s.sampleSeconds * 1000;
                learn('rps', m.rps, s, dt);
                learn('uniqueIps', m.uniqueIps, s, dt);
                learn('newSessions', m.newSessions, s, dt);
            }
        }
        const held = t - since >= s.minStateSeconds * 1000;
        const calm = t - lastHot >= s.calmSeconds * 1000;
        switch (state) {
            case 'normal':
                if (hotStreak >= s.hotSamplesToElevate) go('elevated', { reasons });
                break;
            case 'elevated':
                if (hotStreak >= s.hotSamplesToElevate + s.hotSamplesToAttack) go('attack', { reasons });
                else if (held && calm) go('normal', { reasons: ['calm'] });
                break;
            case 'attack':
                if (held && !hot && t - lastHot >= (s.calmSeconds * 1000) / 2) go('recovering', { reasons: ['calming'] });
                break;
            case 'recovering':
                if (hotStreak >= s.hotSamplesToAttack) go('attack', { reasons });
                else if (held && calm) go('normal', { reasons: ['calm'] });
                break;
            default:
                break;
        }
        return state;
    }

    // Manual control: 'on' forces attack, 'off' forces normal, null returns
    // to automatic detection (from the current state).
    function setOverride(mode, who) {
        if (mode !== 'on' && mode !== 'off' && mode !== null) throw new Error('attack.override');
        override = mode;
        if (mode === 'on') go('attack', { reasons: ['manual'], manual: true, who });
        else if (mode === 'off') go('normal', { reasons: ['manual'], manual: true, who });
        else {
            hotStreak = 0;
            lastHot = now();
        }
        return status();
    }

    // Worker processes follow the leader's state without running detection
    // or transition side effects (notifications, Cloudflare) themselves.
    function mirror(remote) {
        if (!remote || !STATES.includes(remote.state)) return false;
        state = remote.state;
        since = Number.isFinite(remote.since) ? remote.since : now();
        override = remote.override === 'on' || remote.override === 'off' ? remote.override : null;
        return true;
    }

    function status() {
        const s = settings();
        return {
            state,
            active: ACTIVE.has(state),
            since,
            override,
            auto: s.enabled,
            reasons: lastReasons,
            baseline: { ...baseline },
            effects: s.effects,
            history: history.slice().reverse(),
        };
    }

    return {
        sample,
        setOverride,
        status,
        mirror,
        state: () => state,
        active: () => ACTIVE.has(state),
        effects: () => (ACTIVE.has(state) ? settings().effects : null),
    };
}

module.exports = { createAttackMode, DEFAULTS, STATES };
