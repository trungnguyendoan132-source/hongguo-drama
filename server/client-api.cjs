// Thin-client API: license key auth + search/series/play-info (no video proxying).
const { fail } = require('./storage.cjs');
const { DOWNLOAD_QUALITY_OPTIONS } = require('../src/native/download-quality');

const ID = /^\d{1,30}$/;
const TOKEN_TTL_MS = 30 * 24 * 3600 * 1000;

function createClientApi({ licenses, media, search }) {
  function authenticate(request) {
    const header = String(request.headers.authorization || '');
    const match = /^\s*Bearer\s+(\S+)\s*$/i.exec(header);
    if (!match) throw fail('缺少访问令牌', 401, 'CLIENT_TOKEN_MISSING');
    const claims = licenses.verifyToken(match[1]);
    if (!claims) throw fail('访问令牌无效或已过期', 401, 'CLIENT_TOKEN_INVALID');
    const lic = licenses.find(claims.lid);
    if (!lic) throw fail('授权不存在', 403, 'LICENSE_NOT_FOUND');
    if (lic.revoked) throw fail('授权已被吊销', 403, 'LICENSE_REVOKED');
    if (lic.expiresAt && lic.expiresAt <= Date.now()) throw fail('授权已过期', 403, 'LICENSE_EXPIRED');
    return { claims, lic };
  }

  function publicLicense(lic) {
    return { id: lic.id, label: lic.label, expiresAt: lic.expiresAt, revoked: lic.revoked };
  }

  async function handle(request, response, url, send, readBody) {
    const route = url.pathname;
    const method = request.method;

    if (method === 'POST' && route === '/api/client/auth') {
      const payload = await readBody(request);
      if (!payload || typeof payload.licenseKey !== 'string' || payload.licenseKey.length > 200) throw fail('请提供有效的授权码', 400, 'LICENSE_KEY_REQUIRED');
      if (payload.deviceId != null && (typeof payload.deviceId !== 'string' || payload.deviceId.length > 200)) throw fail('设备标识无效', 400);
      const lic = licenses.verifyKey(payload.licenseKey);
      if (!lic) throw fail('授权码无效、已过期或已被吊销', 401, 'LICENSE_KEY_INVALID');
      const { token, expiresAt } = licenses.makeClientToken(lic, { deviceId: payload.deviceId || null, ttlMs: TOKEN_TTL_MS });
      return send(200, { success: true, token, expiresAt, license: publicLicense(lic) });
    }

    if (method === 'GET' && route === '/api/client/me') {
      const { lic } = authenticate(request);
      return send(200, { success: true, license: publicLicense(lic) });
    }

    if (method === 'GET' && route === '/api/client/search') {
      authenticate(request);
      const q = (url.searchParams.get('q') || '').trim();
      const page = Number(url.searchParams.get('page') || 1);
      if (!q || q.length > 200 || !Number.isInteger(page) || page < 1 || page > 50) throw fail('搜索词或页码无效', 400);
      const result = await search(q, { page, retries: 1, deadline: Date.now() + 20000 });
      const results = (result.results || []).filter(item => ID.test(String(item.series_id))).map(item => ({
        series_id: String(item.series_id),
        series_title: String(item.series_title || ''),
        cover: String(item.cover || ''),
        total: Number(item.episode_count ?? item.total ?? 0) || 0,
      }));
      return send(200, { success: true, results, page, hasMore: result.hasMore === true || result.has_more === true });
    }

    const seriesMatch = /^\/api\/client\/series\/([^/]+)$/.exec(route);
    if (method === 'GET' && seriesMatch) {
      authenticate(request);
      if (!ID.test(seriesMatch[1])) throw fail('剧集编号无效', 400);
      return send(200, { success: true, series: await media.series(seriesMatch[1]) });
    }

    if (method === 'POST' && route === '/api/client/play') {
      authenticate(request);
      const payload = await readBody(request);
      if (!payload || typeof payload.seriesId !== 'string' || typeof payload.vid !== 'string'
          || !ID.test(payload.seriesId) || !ID.test(payload.vid)) throw fail('剧集或分集编号无效', 400);
      const quality = payload.quality == null ? 'auto' : payload.quality;
      if (typeof quality !== 'string' || !DOWNLOAD_QUALITY_OPTIONS.includes(quality)) throw fail('画质无效', 400);
      return send(200, { success: true, play: await media.playInfo(payload.seriesId, payload.vid, quality) });
    }

    throw fail('接口不存在', 404);
  }

  return { handle };
}

module.exports = { createClientApi };
