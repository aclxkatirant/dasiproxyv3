'use strict';

// Releases of dasiiproxy on GitHub (public, no token): the list the
// dashboard's Updates page offers, newest first.
//
// Only tags shaped like vMAJOR.MINOR.PATCH (optionally -prerelease) are
// kept. The same pattern is checked again by the update agents before a tag
// reaches git or a shell, so nothing else can ever be installed.

const DEFAULT_REPO = 'mcnkc/dasiproxyv3';
const API = 'https://api.github.com';
const TAG_RE = /^v(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:-([0-9A-Za-z.]{1,32}))?$/;
const MAX_RELEASES = 30;
const MAX_NOTES = 20000;
const FETCH_TIMEOUT_MS = 15000;

// 'v3.4.2' -> { major, minor, patch, pre } or null.
function parseTag(tag) {
    const m = TAG_RE.exec(String(tag || ''));
    if (!m) return null;
    return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), pre: m[4] || '' };
}

// Semver order of two tags (or bare versions like '3.4.2'); a prerelease
// sorts before its release. Unparseable input sorts first.
function compare(a, b) {
    const pa = parseTag(String(a).startsWith('v') ? a : `v${a}`);
    const pb = parseTag(String(b).startsWith('v') ? b : `v${b}`);
    if (!pa || !pb) return pa ? 1 : pb ? -1 : 0;
    for (const k of ['major', 'minor', 'patch']) if (pa[k] !== pb[k]) return pa[k] - pb[k];
    if (pa.pre === pb.pre) return 0;
    if (!pa.pre) return 1;
    if (!pb.pre) return -1;
    return pa.pre < pb.pre ? -1 : 1;
}

const str = (v, max) => (typeof v === 'string' ? v.slice(0, max) : '');

// GitHub's release objects -> the fields the dashboard shows.
function normalize(list) {
    if (!Array.isArray(list)) throw Object.assign(new Error('update.badResponse'), { code: 'update.badResponse' });
    const out = [];
    for (const r of list) {
        if (!r || typeof r !== 'object' || r.draft) continue;
        if (!parseTag(r.tag_name)) continue;
        out.push({
            tag: r.tag_name,
            name: str(r.name, 200) || r.tag_name,
            prerelease: Boolean(r.prerelease),
            publishedAt: str(r.published_at, 40),
            notes: str(r.body, MAX_NOTES),
            url: /^https:\/\/github\.com\//.test(r.html_url || '') ? str(r.html_url, 300) : '',
        });
    }
    out.sort((x, y) => compare(y.tag, x.tag));
    return out.slice(0, MAX_RELEASES);
}

async function fetchReleases({ repo = DEFAULT_REPO, fetchImpl = globalThis.fetch } = {}) {
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/.test(repo)) throw Object.assign(new Error('update.badRepo'), { code: 'update.badRepo' });
    const res = await fetchImpl(`${API}/repos/${repo}/releases?per_page=${MAX_RELEASES}`, {
        headers: { accept: 'application/vnd.github+json', 'user-agent': 'dasiiproxy-updater', 'x-github-api-version': '2022-11-28' },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        redirect: 'follow',
    });
    if (!res.ok) throw Object.assign(new Error(`update.http.${res.status}`), { code: 'update.http', status: res.status });
    return normalize(await res.json());
}

module.exports = { DEFAULT_REPO, TAG_RE, parseTag, compare, normalize, fetchReleases };
