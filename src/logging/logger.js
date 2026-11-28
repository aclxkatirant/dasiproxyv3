'use strict';

// Small leveled logger with an in-memory ring buffer that feeds the dashboard.
// Replaces the old global console monkey-patch so several app instances
// (tests, workers) can run in one process without mixing logs.

const ANSI = /\x1b\[[0-9;]*m/g;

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

function createLogger({ ringSize = 200, silent = false, sink = console } = {}) {
    const recent = [];

    function write(type, args) {
        const message = formatArgs(args).replace(ANSI, '');
        recent.push({ time: new Date().toISOString(), type, message });
        if (recent.length > ringSize) recent.shift();
        if (silent) return;
        const fn = type === 'error' ? sink.error : type === 'warn' ? sink.warn : sink.log;
        fn.apply(sink, args);
    }

    return {
        info: (...args) => write('info', args),
        warn: (...args) => write('warn', args),
        error: (...args) => write('error', args),
        recent: () => recent.slice(),
    };
}

module.exports = { createLogger };
