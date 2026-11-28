'use strict';

// dasiiproxy dashboard client.
// Security rules for this file:
// - Never parse HTML strings into the DOM. Build nodes with el() and set
//   text with textContent (test/dashboard-ui.test.js enforces this).
// - No inline handlers: events are bound here, mostly via data-action.
// - Every state-changing request carries the session's CSRF token.
// User-visible strings come from /assets/tr.json (language policy).

(function () {
    let dict = {};
    let csrfToken = null;
    let pollTimer = null;
    let sessionPage = 1;
    let sessionPages = 1;
    let currentLogType = 'access';
    let totpEnabled = false;

    const $ = (id) => document.getElementById(id);

    function t(key, vars) {
        let node = dict;
        for (const part of key.split('.')) node = node && typeof node === 'object' ? node[part] : undefined;
        if (typeof node !== 'string') return key;
        return node.replace(/\{\{(\w+)\}\}/g, (m, name) => (vars && name in vars ? String(vars[name]) : m));
    }

    // el('div', { class: 'x', text: 'y', attrs: { title: 'z' } }, [children])
    function el(tag, opts, children) {
        const node = document.createElement(tag);
        const o = opts || {};
        if (o.class) node.className = o.class;
        if (o.text !== undefined) node.textContent = String(o.text);
        if (o.attrs) for (const [k, v] of Object.entries(o.attrs)) node.setAttribute(k, String(v));
        if (o.data) for (const [k, v] of Object.entries(o.data)) node.dataset[k] = String(v);
        for (const child of children || []) node.append(child);
        return node;
    }
    const icon = (cls) => el('i', { class: cls, attrs: { 'aria-hidden': 'true' } });

    function clear(node) {
        node.replaceChildren();
    }

    // ---- API ----
    async function api(method, url, body) {
        const headers = {};
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken;
        const res = await fetch(url, {
            method,
            headers,
            credentials: 'same-origin',
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        let data = null;
        try {
            data = await res.json();
        } catch {
            data = null;
        }
        if (res.status === 401 && url !== '/api/login') {
            stopPolling();
            showLogin();
        }
        if (!res.ok) {
            const err = new Error((data && data.error) || t('ui.common.failed'));
            err.status = res.status;
            err.code = data && data.code;
            throw err;
        }
        return data;
    }

    function report(err) {
        window.alert(err && err.message ? err.message : t('ui.common.failed'));
    }

    // ---- login ----
    function showLogin(message) {
        const overlay = $('login-overlay');
        overlay.style.display = 'flex';
        overlay.style.opacity = '1';
        $('login-error').textContent = message || '';
        $('login-password').focus();
    }

    function hideLogin() {
        const overlay = $('login-overlay');
        overlay.style.opacity = '0';
        setTimeout(() => (overlay.style.display = 'none'), 250);
    }

    async function onLogin(event) {
        event.preventDefault();
        const errBox = $('login-error');
        errBox.textContent = '';
        const body = { password: $('login-password').value };
        const totpInput = $('login-totp');
        if (!totpInput.classList.contains('hidden')) body.totp = totpInput.value.trim();
        try {
            const data = await api('POST', '/api/login', body);
            csrfToken = data.csrfToken;
            $('login-password').value = '';
            totpInput.value = '';
            hideLogin();
            startPolling();
        } catch (err) {
            if (err.code === 'auth.totpRequired') {
                totpInput.classList.remove('hidden');
                totpInput.focus();
                errBox.textContent = t('ui.login.totpNeeded');
                return;
            }
            errBox.textContent = err.status ? err.message : t('ui.common.serverUnreachable');
        }
    }

    async function logout() {
        try {
            await api('POST', '/api/logout');
        } catch {
            // the session is gone either way
        }
        csrfToken = null;
        stopPolling();
        showLogin();
    }

    // ---- navigation ----
    const TITLES = ['overview', 'routes', 'security', 'sessions', 'logs', 'settings'];
    function goToStep(index) {
        $('slider').style.transform = `translateX(${-(index * 16.666666)}%)`;
        document.querySelectorAll('.nav-item[data-step]').forEach((item) => {
            const active = Number(item.dataset.step) === index;
            item.classList.toggle('active', active);
            if (active) item.setAttribute('aria-current', 'page');
            else item.removeAttribute('aria-current');
        });
        $('page-title').textContent = t(`ui.titles.${TITLES[index]}`);
        if (index === 3) loadSessions(sessionPage);
        if (index === 4) loadLogs();
    }

    // ---- polling ----
    function startPolling() {
        stopPolling();
        refresh();
        pollTimer = setInterval(() => {
            if (!document.hidden) refresh();
        }, 3000);
    }
    function stopPolling() {
        if (pollTimer) clearInterval(pollTimer);
        pollTimer = null;
    }

    async function refresh() {
        try {
            const [status, config, vhosts] = await Promise.all([
                api('GET', '/api/status'),
                api('GET', '/api/config'),
                api('GET', '/api/vhosts'),
            ]);
            renderStatus(status, config, vhosts);
            renderVhosts(vhosts, status);
            renderConfig(config);
        } catch (err) {
            if (err.status !== 401) console.error('dashboard refresh failed', err);
        }
    }

    function fmt(n) {
        return Number(n).toLocaleString('tr-TR');
    }

    function renderStatus(status, config, vhosts) {
        $('system-version').textContent = status.version ? `v${status.version}` : '';
        $('stat-requests').textContent = fmt(status.totalRequests);
        $('stat-aibots').textContent = fmt(status.aiBotBlocks);
        $('stat-sessions').textContent = fmt(status.connections);
        $('stat-routes').textContent = fmt(Object.keys(vhosts).length);
        $('stat-latency').textContent = `~${fmt(status.avgResponseTime)} ms`;
        const d = Math.floor(status.uptime / 86400);
        const h = Math.floor((status.uptime % 86400) / 3600);
        const m = Math.floor((status.uptime % 3600) / 60);
        $('stat-uptime').textContent = t('ui.overview.uptime', { d, h, m });

        const ai = $('stat-aibots-desc');
        ai.textContent = config.blockAIBots ? t('ui.overview.aiOn') : t('ui.overview.aiOff');
        ai.className = `card-desc ${config.blockAIBots ? 'text-ok' : 'text-bad'}`;

        const lat = $('stat-latency-desc');
        const ms = status.avgResponseTime;
        lat.textContent = ms < 100 ? t('ui.overview.latencyFast') : ms < 300 ? t('ui.overview.latencyOk') : t('ui.overview.latencySlow');
        lat.className = `card-desc ${ms < 100 ? 'text-ok' : ms < 300 ? 'text-warn' : 'text-bad'}`;
    }

    function renderVhosts(vhosts, status) {
        const body = $('vhosts-body');
        clear(body);
        const entries = Object.entries(vhosts);
        if (entries.length === 0) {
            body.append(el('tr', { class: 'empty-row' }, [el('td', { text: t('ui.routes.empty'), attrs: { colspan: 3 } })]));
        }
        for (const [domain, port] of entries) {
            const target = port === 'maintenance' ? t('ui.routes.maintenance') : t('ui.routes.target', { port });
            const del = el(
                'button',
                {
                    class: 'btn btn-ghost btn-icon btn-delete',
                    attrs: { type: 'button', 'aria-label': t('ui.routes.delete', { domain }) },
                    data: { action: 'delete-vhost', domain },
                },
                [icon('fas fa-trash')]
            );
            body.append(
                el('tr', {}, [
                    el('td', {}, [el('div', { class: 'domain-cell' }, [el('div', { class: 'domain-icon' }, [icon('fas fa-globe')]), el('span', { text: domain })])]),
                    el('td', { class: 'mono', text: target }),
                    el('td', {}, [del]),
                ])
            );
        }
        const dashboardRouted = entries.some(([, port]) => String(port) === String(status.dashboardPort || 8081));
        $('dashboard-access-card').classList.toggle('hidden', dashboardRouted);
    }

    function secretState(info) {
        if (!info || !info.set) return t('ui.secret.notSet');
        return info.source === 'env' ? t('ui.secret.env') : t('ui.secret.set');
    }

    function renderConfig(config) {
        const editing = document.activeElement && document.activeElement.matches('input, textarea');
        document.querySelectorAll('input[data-config]').forEach((input) => {
            if (document.activeElement !== input) input.checked = Boolean(config[input.dataset.config]);
        });

        const s = config.secrets || {};
        const key = s.dpSessionApiKey;
        $('api-key-state').textContent = key && key.set ? (key.source === 'env' ? t('ui.api.keyEnv') : t('ui.api.keySet')) : t('ui.api.keyNotSet');
        $('discord-webhook-state').textContent = secretState(s.discordWebhook);
        $('cf-api-token').placeholder = secretState(s.cfApiToken);

        if (!editing) {
            $('api-domain').value = config.dpSessionApiDomain || '';
            $('cf-zone-id').value = config.cfZoneId || '';
            $('cf-server-ip').value = config.serverPublicIp || '';
        }

        const cfReady = Boolean(config.enableCloudflare && s.cfApiToken && s.cfApiToken.set && config.cfZoneId && config.serverPublicIp);
        $('cloudflare-setup-card').classList.toggle('hidden', cfReady);

        renderWhitelist(config.ipWhitelist || []);

        totpEnabled = Boolean(s.totpSecret && s.totpSecret.set);
        $('totp-state').textContent = totpEnabled ? t('ui.totp.on') : t('ui.totp.off');
        $('btn-totp-setup').classList.toggle('hidden', totpEnabled);
        $('totp-password').classList.toggle('hidden', !totpEnabled);
        $('btn-totp-submit').textContent = totpEnabled ? t('ui.totp.disable') : t('ui.totp.enable');
    }

    function renderWhitelist(ips) {
        $('whitelist-summary').textContent = t('ui.whitelist.count', { n: ips.length });
        const list = $('whitelist-list');
        clear(list);
        if (ips.length === 0) list.append(el('div', { class: 'desc-text', text: t('ui.whitelist.empty') }));
        for (const ip of ips) {
            list.append(
                el('button', { class: 'tag chip', attrs: { type: 'button' }, data: { action: 'remove-whitelist', ip } }, [
                    icon('fas fa-shield-halved'),
                    el('span', { text: ip }),
                    icon('fas fa-times'),
                ])
            );
        }
    }

    // ---- logs ----
    async function loadLogs() {
        const box = $('log-container');
        clear(box);
        box.append(el('div', { class: 'muted', text: t('ui.common.loading') }));
        try {
            const data = await api('GET', currentLogType === 'access' ? '/api/access-logs' : '/api/logs');
            clear(box);
            if (!data || data.length === 0) {
                box.append(el('div', { class: 'muted', text: t('ui.logs.empty') }));
                return;
            }
            const frag = document.createDocumentFragment();
            for (const entry of data) {
                if (currentLogType === 'access') {
                    const m = /^\[(.*?)\] (.*)$/.exec(entry);
                    frag.append(
                        el('div', { class: 'log-entry' }, m
                            ? [el('span', { class: 'log-time', text: `[${m[1]}]` }), el('span', { class: 'log-type info', text: '[access]' }), el('span', { text: m[2] })]
                            : [el('span', { text: entry })])
                    );
                } else {
                    const type = ['error', 'warn'].includes(entry.type) ? entry.type : 'info';
                    const time = new Date(entry.time).toLocaleTimeString('tr-TR');
                    frag.append(
                        el('div', { class: 'log-entry' }, [
                            el('span', { class: 'log-time', text: `[${time}]` }),
                            el('span', { class: `log-type ${type}`, text: `[${type}]` }),
                            el('span', { text: entry.message }),
                        ])
                    );
                }
            }
            box.append(frag);
            box.scrollTop = box.scrollHeight;
        } catch {
            clear(box);
            box.append(el('div', { class: 'text-bad', text: t('ui.logs.failed') }));
        }
    }

    function setLogType(type) {
        currentLogType = type;
        for (const [id, kind] of [['btn-access-logs', 'access'], ['btn-system-logs', 'system']]) {
            const b = $(id);
            b.className = `btn ${kind === type ? 'btn-primary' : 'btn-ghost'}`;
            b.setAttribute('aria-selected', String(kind === type));
        }
        loadLogs();
    }

    // ---- sessions ----
    async function loadSessions(page) {
        const p = Math.max(1, page || 1);
        const search = $('session-search').value.trim();
        const body = $('sessions-body');
        try {
            const data = await api('GET', `/api/sessions/list?page=${p}&search=${encodeURIComponent(search)}`);
            sessionPage = data.page;
            sessionPages = data.totalPages;
            $('session-info').textContent = t('ui.sessions.info', { total: fmt(data.total), page: data.page, pages: data.totalPages });
            clear(body);
            if (!data.items || data.items.length === 0) {
                body.append(el('tr', { class: 'empty-row' }, [el('td', { text: t('ui.sessions.empty'), attrs: { colspan: 3 } })]));
                return;
            }
            for (const item of data.items) {
                const parts = item.fingerprint.split('|');
                const ua = parts[1] || '';
                const badge = el('span', {
                    class: item.isBanned ? 'status-badge offline' : 'status-badge',
                    text: item.isBanned ? t('ui.sessions.banned') : t('ui.sessions.active'),
                });
                const details = el(
                    'button',
                    {
                        class: 'btn btn-ghost btn-small',
                        attrs: { type: 'button', 'aria-label': t('ui.sessions.details') },
                        data: { action: 'session-details', sid: item.sid, ip: item.ip, ua },
                    },
                    [icon('fas fa-search')]
                );
                const action = el('button', {
                    class: `btn btn-ghost btn-small ${item.isBanned ? 'text-ok' : 'text-bad'}`,
                    text: item.isBanned ? t('ui.sessions.unban') : t('ui.sessions.ban'),
                    attrs: { type: 'button' },
                    data: { action: item.isBanned ? 'unban-ip' : 'ban-ip', ip: item.ip },
                });
                body.append(
                    el('tr', {}, [
                        el('td', {}, [
                            el('div', { class: 'strong', text: parts[0] || t('ui.sessions.unknown') }),
                            el('div', { class: 'ua-line', text: ua.length > 40 ? `${ua.slice(0, 40)}…` : ua }),
                        ]),
                        el('td', {}, [el('div', { class: 'mono', text: item.sid })]),
                        el('td', {}, [el('div', { class: 'session-actions' }, [badge, details, action])]),
                    ])
                );
            }
        } catch (err) {
            if (err.status !== 401) console.error('session load failed', err);
        }
    }

    async function openSessionModal(sid, ip, ua) {
        $('session-modal').classList.add('active');
        $('modal-sid').textContent = sid;
        $('modal-ip').textContent = ip;
        $('modal-ua').textContent = ua || t('ui.sessions.unknown');
        // Built with URL APIs so the IP cannot change the link's target.
        const link = new URL('https://check-host.net/ip-info');
        link.searchParams.set('host', ip);
        $('modal-checkhost').href = link.toString();
        const history = $('modal-history');
        history.textContent = t('ui.common.loading');
        try {
            const logs = await api('GET', `/api/sessions/logs?sid=${encodeURIComponent(sid)}`);
            history.textContent = logs.length ? logs.join('\n') : t('ui.sessions.noHistory');
        } catch {
            history.textContent = t('ui.logs.failed');
        }
        $('session-modal').querySelector('.modal-close').focus();
    }

    function closeModal() {
        $('session-modal').classList.remove('active');
    }

    // ---- actions ----
    async function updateConfig(patch) {
        const data = await api('POST', '/api/config', patch);
        renderConfig(data.config);
        return data;
    }

    const actions = {
        logout,
        'refresh-logs': loadLogs,
        'close-modal': closeModal,
        'sessions-prev': () => loadSessions(sessionPage - 1),
        'sessions-next': () => loadSessions(Math.min(sessionPages, sessionPage + 1)),
        'session-details': (d) => openSessionModal(d.sid, d.ip, d.ua),
        'ban-ip': async (d) => {
            if (!window.confirm(t('ui.sessions.confirmBan', { ip: d.ip }))) return;
            await api('POST', '/api/sessions/ban', { ip: d.ip });
            loadSessions(sessionPage);
        },
        'unban-ip': async (d) => {
            await api('POST', '/api/sessions/unban', { ip: d.ip });
            loadSessions(sessionPage);
        },
        'delete-vhost': async (d) => {
            if (!window.confirm(t('ui.common.confirmDelete', { item: d.domain }))) return;
            await api('POST', '/api/vhosts/delete', { domain: d.domain });
            refresh();
        },
        'remove-whitelist': async (d) => {
            if (!window.confirm(t('ui.whitelist.remove', { ip: d.ip }))) return;
            await api('POST', '/api/whitelist/delete', { ip: d.ip });
            refresh();
        },
        'rotate-key': async () => {
            if (!window.confirm(t('ui.api.confirmRotate'))) return;
            const data = await api('POST', '/api/dpsession/key');
            $('api-key-output').value = data.key;
            $('api-key-state').textContent = t('ui.api.keyShownOnce');
        },
        'clear-webhook': async () => {
            await updateConfig({ discordWebhook: '' });
            window.alert(t('ui.common.saved'));
        },
        'totp-setup': async () => {
            const data = await api('POST', '/api/2fa/setup');
            $('totp-secret').value = data.secret;
            $('totp-uri').value = data.otpauthUrl;
            $('totp-setup').classList.remove('hidden');
            $('totp-code').focus();
        },
    };

    const forms = {
        'login-form': onLogin,
        'vhost-form': async () => {
            await api('POST', '/api/vhosts/add', { domain: $('vhost-domain').value.trim(), port: $('vhost-port').value.trim() });
            $('vhost-domain').value = '';
            $('vhost-port').value = '';
            refresh();
        },
        'api-domain-form': async () => {
            await updateConfig({ dpSessionApiDomain: $('api-domain').value.trim() });
            window.alert(t('ui.common.saved'));
        },
        'session-search-form': () => loadSessions(1),
        'webhook-form': async () => {
            const value = $('discord-webhook').value.trim();
            if (!value) return;
            await updateConfig({ discordWebhook: value });
            $('discord-webhook').value = '';
            window.alert(t('ui.common.saved'));
        },
        'whitelist-form': async () => {
            const ip = $('whitelist-ip-input').value.trim();
            if (!ip) return;
            await api('POST', '/api/whitelist/add', { ip });
            $('whitelist-ip-input').value = '';
            refresh();
        },
        'cf-form': async () => {
            const patch = { cfZoneId: $('cf-zone-id').value.trim(), serverPublicIp: $('cf-server-ip').value.trim() };
            const token = $('cf-api-token').value.trim();
            if (token) patch.cfApiToken = token; // an empty field keeps the stored token
            await updateConfig(patch);
            $('cf-api-token').value = '';
            window.alert(t('ui.common.saved'));
        },
        'password-form': async () => {
            const data = await api('POST', '/api/password', { currentPassword: $('pw-current').value, newPassword: $('pw-new').value });
            csrfToken = data.csrfToken;
            $('pw-current').value = '';
            $('pw-new').value = '';
            window.alert(t('ui.password.changed'));
        },
        'totp-form': async () => {
            const code = $('totp-code').value.trim();
            if (totpEnabled) {
                await api('POST', '/api/2fa/disable', { password: $('totp-password').value, code });
                $('totp-password').value = '';
                window.alert(t('ui.totp.disabled'));
            } else {
                await api('POST', '/api/2fa/enable', { code });
                $('totp-setup').classList.add('hidden');
                $('totp-secret').value = '';
                $('totp-uri').value = '';
                window.alert(t('ui.totp.enabled'));
            }
            $('totp-code').value = '';
            refresh();
        },
    };

    function bindEvents() {
        document.addEventListener('click', (event) => {
            const stepBtn = event.target.closest('[data-step]');
            if (stepBtn) return goToStep(Number(stepBtn.dataset.step));
            const logBtn = event.target.closest('[data-log-type]');
            if (logBtn) return setLogType(logBtn.dataset.logType);
            const actionEl = event.target.closest('[data-action]');
            if (actionEl && actions[actionEl.dataset.action]) {
                Promise.resolve(actions[actionEl.dataset.action]({ ...actionEl.dataset })).catch(report);
                return;
            }
            if (event.target.id === 'session-modal') closeModal();
        });

        document.addEventListener('submit', (event) => {
            const handler = forms[event.target.id];
            if (!handler) return;
            event.preventDefault();
            Promise.resolve(handler(event)).catch(report);
        });

        document.addEventListener('change', (event) => {
            const input = event.target;
            if (!input.matches('input[type=checkbox][data-config]')) return;
            updateConfig({ [input.dataset.config]: input.checked }).catch((err) => {
                input.checked = !input.checked;
                report(err);
            });
        });

        document.addEventListener('keydown', (event) => {
            if (event.key === 'Escape') closeModal();
        });

        document.addEventListener('visibilitychange', () => {
            if (!document.hidden && pollTimer) refresh();
        });
    }

    async function init() {
        try {
            dict = await (await fetch('/assets/tr.json', { credentials: 'same-origin' })).json();
        } catch {
            dict = {};
        }
        bindEvents();
        try {
            const s = await api('GET', '/api/session');
            if (s.authenticated) {
                csrfToken = s.csrfToken;
                hideLogin();
                startPolling();
            } else {
                showLogin(s.passwordSet ? '' : t('ui.login.passwordNotSet'));
            }
        } catch {
            showLogin(t('ui.common.serverUnreachable'));
        }
    }

    init();
})();
