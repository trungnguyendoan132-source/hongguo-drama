// Thin-client API: license key auth + search/series/play-info (no video proxying).
const { fail } = require('./storage.cjs');
const { DOWNLOAD_QUALITY_OPTIONS } = require('../src/native/download-quality');

const ID = /^(?:\d{1,30}|(?:hema|xifan|reelshort|dramabox|custom)(?::[A-Za-z0-9_\-]+)+)$/;
const SOURCES = new Set(['hongguo', 'hema', 'xifan', 'reelshort', 'dramabox']);
const PLATFORMS = [
  { id: 'hongguo', name: 'Hongguo', categories: [
    { id: 'hot-drama', name: 'Thịnh hành' },
    { id: 'real-drama', name: 'Phim ngắn' },
    { id: 'comic-drama', name: 'Truyện động' },
    { id: 'ai-drama', name: 'Phim AI' },
    { id: 'hot-real-drama', name: 'Top phim ngắn' },
    { id: 'hot-comic-drama', name: 'Top truyện động' },
    { id: 'hot-ai-drama', name: 'Top phim AI' },
    { id: 'new', name: 'Mới nhất' },
  ] },
  { id: 'hema', name: 'Hema', categories: [{ id: '', name: 'Đề xuất' }] },
  { id: 'xifan', name: 'Xifan', categories: [{ id: '', name: 'Đề xuất' }] },
  { id: 'reelshort', name: 'ReelShort', categories: [{ id: '', name: 'Đề xuất' }] },
  { id: 'dramabox', name: 'DramaBox', categories: [{ id: '', name: 'Đề xuất' }] },
];
const HONGGUO_CATEGORIES = new Set(['real-drama', 'comic-drama', 'ai-drama', 'hot-drama', 'hot-real-drama', 'hot-comic-drama', 'hot-ai-drama', 'new']);
const TOKEN_TTL_MS = 30 * 24 * 3600 * 1000;

function normalizeResults(result, page) {
  return {
    results: (result?.results || []).filter(item => ID.test(String(item?.series_id))).map(item => ({
      series_id: String(item.series_id),
      series_title: String(item.series_title || ''),
      cover: String(item.cover || ''),
      total: Number(item.episode_count ?? item.total ?? 0) || 0,
      description: String(item.description || item.intro || '').slice(0, 400),
    })),
    page,
    hasMore: result?.hasMore === true || result?.has_more === true,
  };
}

async function searchBySource(source, q, page, searchHongguo) {
  const deadline = Date.now() + 30000;
  if (!source || source === 'hongguo') {
    const result = await searchHongguo(q, { page, retries: 1, deadline });
    return normalizeResults(result, page);
  }
  if (source.startsWith('custom:')) {
    const custom = require('../src/native/custom-source');
    const result = await custom.searchSeries(q, { source, page });
    if (result?.success === false) throw fail(result.error || '自定义源搜索失败', 502, 'SOURCE_ERROR');
    return normalizeResults(result, page);
  }
  if (!SOURCES.has(source)) throw fail('不支持的内容来源', 400, 'SOURCE_INVALID');
  const mod = require(`../src/native/${source}`);
  const result = await mod.search(q, page, { deadline });
  if (result?.success === false) throw fail(result.error || `${source} 搜索失败`, 502, 'SOURCE_ERROR');
  return normalizeResults(result, page);
}

async function catalogBySource(source, { page, genre, category, forceRefresh }) {
  if (!SOURCES.has(source)) throw fail('不支持的内容来源', 400, 'SOURCE_INVALID');
  if (source === 'hongguo' && category === 'new') {
    const listed = await require('../src/native/hongguo-app-new').listNewReleases({ pages: 2, deadline: Date.now() + 25000, useCache: !forceRefresh });
    const items = (listed?.items || []).map(item => ({
      series_id: String(item.series_id), series_title: String(item.series_title || ''), cover: String(item.cover || ''),
      total: Number(item.episode_count ?? item.total ?? 0) || 0, description: String(item.description || '').slice(0, 400),
    }));
    return { results: items, page: 1, hasMore: false, genres: [] };
  }
  let result;
  if (source === 'hongguo') {
    if (category && !HONGGUO_CATEGORIES.has(category)) throw fail('分类无效', 400, 'CATEGORY_INVALID');
    const catalogMod = require('../src/native/hongguo-app-catalog');
    const opts = { category: category || 'real-drama', genre, page, forceRefresh: forceRefresh === true };
    result = await catalogMod.browseList(opts);
    if (result?.success === false && /超时|timeout/i.test(String(result.error || ''))) {
      result = await catalogMod.browseList({ ...opts, forceRefresh: true });
    }
  } else if (source === 'reelshort') {
    result = await require('../src/native/reelshort').browseList({ page, genre });
  } else {
    result = await require(`../src/native/${source}`).browseList({ genre, page, forceRefresh: forceRefresh === true, deadline: Date.now() + 35000 });
  }
  if (result?.success === false) throw fail(result.error || `${source} 目录加载失败`, 502, 'SOURCE_ERROR');
  const normalized = normalizeResults(result, page);
  const genres = (result?.genres || []).filter(g => g && typeof g.slug === 'string' && typeof g.label === 'string')
    .map(g => ({ slug: g.slug, label: g.label }));
  return { ...normalized, genres };
}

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

    if (method === 'GET' && route === '/api/client/sources') {
      authenticate(request);
      return send(200, { success: true, sources: PLATFORMS });
    }

    if (method === 'GET' && route === '/api/client/catalog') {
      authenticate(request);
      const source = (url.searchParams.get('source') || 'hongguo').trim().toLowerCase();
      const page = Number(url.searchParams.get('page') || 1);
      const genre = (url.searchParams.get('genre') || '').trim();
      const category = (url.searchParams.get('category') || '').trim();
      const forceRefresh = url.searchParams.get('force') === '1';
      if (!Number.isInteger(page) || page < 1 || page > 50 || genre.length > 80) throw fail('页码或分类参数无效', 400);
      const catalog = await catalogBySource(source, { page, genre, category, forceRefresh });
      return send(200, { success: true, source, ...catalog });
    }

    if (method === 'GET' && route === '/api/client/search') {
      authenticate(request);
      const q = (url.searchParams.get('q') || '').trim();
      const page = Number(url.searchParams.get('page') || 1);
      const source = (url.searchParams.get('source') || '').trim().toLowerCase();
      if (!q || q.length > 200 || !Number.isInteger(page) || page < 1 || page > 50) throw fail('搜索词或页码无效', 400);
      if (source.startsWith('custom:')) {
        if (!/^custom:[a-f\d]{8}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{12}$/i.test(source)) throw fail('自定义源编号无效', 400);
      } else if (source && !SOURCES.has(source)) throw fail('不支持的内容来源', 400, 'SOURCE_INVALID');
      const result = await searchBySource(source, q, page, search);
      return send(200, { success: true, ...result });
    }

    const seriesMatch = /^\/api\/client\/series\/([^/]+)$/.exec(route);
    if (method === 'GET' && seriesMatch) {
      authenticate(request);
      let seriesId;
      try { seriesId = decodeURIComponent(seriesMatch[1]); } catch { throw fail('剧集编号无效', 400); }
      if (!ID.test(seriesId)) throw fail('剧集编号无效', 400);
      return send(200, { success: true, series: await media.series(seriesId) });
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
