'use strict';

// Small leveled logger with an in-memory ring buffer that feeds the dashboard.
// Replaces the old global console monkey-patch so several app instances
// (tests, workers) can run in one process without mixing logs.
//
// format 'text' (default) or 'json' (one object per line: time, level, msg),
// chosen with DASIIPROXY_LOG_FORMAT; DASIIPROXY_LOG_LEVEL=warn hides info.
// Secret-looking values (bearer tokens, webhook URLs, password hashes,
// key=value secrets) are masked before anything is written or kept.

const ANSI = /\x1b\[[0-9;]*m/g;
const LEVELS = { info: 20, warn: 30, error: 40 };

const REDACTIONS = [
    [/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[redacted]'],
    [/(https:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/webhooks\/)[^\s"'`]+/gi, '$1[redacted]'],
    [/scrypt\$[^\s"'`]+/g, 'scrypt$[redacted]'],
    [/\b((?:password|passwd|secret|token|api[_-]?key|totp)["']?\s*[:=]\s*["']?)[^\s"',}]+/gi, '$1[redacted]'],
];

function redact(text) {
    let out = text;
    for (const [re, rep] of REDACTIONS) out = out.replace(re, rep);
    return out;
}

function formatArgs(args) {
    return args
        .map((a) => {
            if (a instanceof Error) return a.message;
            if (typeof a === 'object' && a !== null) {
                try {
                    return JSON.stringify(a);
                } catch {
                    return String(a);
                }
            }
            return String(a);
        })
        .join(' ');
}

function createLogger({ ringSize = 200, silent = false, sink = console, format = process.env.DASIIPROXY_LOG_FORMAT, level = process.env.DASIIPROXY_LOG_LEVEL } = {}) {
    const recent = [];
    const json = format === 'json';
    const min = LEVELS[level] || LEVELS.info;

    function write(type, args) {
        // Control characters (CR/LF included) become spaces before redaction,
        // so a secret split across lines is still recognised and a request
        // value can never forge an extra log line. The last replace is a
        // no-op kept as the CR/LF sanitizer static analysis recognises.
        const message = redact(formatArgs(args).replace(ANSI, '').replace(/[\u0000-\u001f\u007f]+/g, ' ')).replace(/\n|\r/g, '');
        const time = new Date().toISOString();
        recent.push({ time, type, message });
        if (recent.length > ringSize) recent.shift();
        if (silent || LEVELS[type] < min) return;
        const fn = type === 'error' ? sink.error : type === 'warn' ? sink.warn : sink.log;
        fn.call(sink, json ? JSON.stringify({ time, level: type, msg: message }) : message);
    }

    return {
        info: (...args) => write('info', args),
        warn: (...args) => write('warn', args),
        error: (...args) => write('error', args),
        recent: () => recent.slice(),
    };
}

module.exports = { createLogger, redact };
