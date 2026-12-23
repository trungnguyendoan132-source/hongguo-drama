// License store and client token signing for the thin-client API.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const TOKEN_TTL_MS = 30 * 24 * 3600 * 1000;

function b64url(buf) { return Buffer.from(buf).toString('base64url'); }
function hmac(secret, data) { return crypto.createHmac('sha256', secret).update(data).digest(); }
function sha256(text) { return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex'); }

class LicenseStore {
  constructor(dataRoot) {
    this.dataRoot = path.resolve(dataRoot);
    fs.mkdirSync(this.dataRoot, { recursive: true });
    this.secretFile = path.join(this.dataRoot, 'client-secret.json');
    this.file = path.join(this.dataRoot, 'licenses.json');
    this.secret = this.loadSecret();
    this.licenses = this.loadLicenses();
  }
  loadSecret() {
    try {
      const parsed = JSON.parse(fs.readFileSync(this.secretFile, 'utf8'));
      const buf = Buffer.from(String(parsed.secret || ''), 'hex');
      if (buf.length === 32) return buf;
    } catch {}
    const buf = crypto.randomBytes(32);
    fs.writeFileSync(this.secretFile, JSON.stringify({ secret: buf.toString('hex') }), { mode: 0o600 });
    return buf;
  }
  loadLicenses() {
    try {
      const parsed = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if (parsed?.version === 1 && Array.isArray(parsed.licenses)) return parsed.licenses;
    } catch {}
    return [];
  }
  save() {
    const tmp = `${this.file}.${crypto.randomUUID()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ version: 1, licenses: this.licenses }), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }
  issue({ label = '', days = 30, note = '' } = {}) {
    const key = `HG-${crypto.randomBytes(16).toString('hex').toUpperCase()}`;
    const now = Date.now();
    const record = {
      id: crypto.randomUUID(), label: String(label || ''), note: String(note || ''),
      keyHash: sha256(key.toUpperCase()), createdAt: now,
      expiresAt: days > 0 ? now + days * 86400000 : null, revoked: false,
    };
    this.licenses.push(record);
    this.save();
    return { key, record };
  }
  find(id) { return this.licenses.find(item => item.id === id) || null; }
  findByKey(key) {
    if (typeof key !== 'string') return null;
    const hash = sha256(key.trim().toUpperCase());
    return this.licenses.find(item => item.keyHash === hash) || null;
  }
  verifyKey(key) {
    const lic = this.findByKey(key);
    if (!lic || lic.revoked) return null;
    if (lic.expiresAt && lic.expiresAt <= Date.now()) return null;
    return lic;
  }
  revoke(id) {
    const lic = this.find(id);
    if (!lic) return null;
    lic.revoked = true;
    this.save();
    return lic;
  }
  signToken(payload) {
    const body = b64url(JSON.stringify(payload));
    const sig = b64url(hmac(this.secret, body));
    return `${body}.${sig}`;
  }
  verifyToken(token) {
    if (typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [body, sig] = parts;
    let expected;
    try { expected = hmac(this.secret, body); } catch { return null; }
    let given;
    try { given = Buffer.from(sig, 'base64url'); } catch { return null; }
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
    let payload;
    try { payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
    if (!payload || typeof payload.exp !== 'number' || payload.exp <= Date.now()) return null;
    return payload;
  }
  makeClientToken(lic, { deviceId = null, ttlMs = TOKEN_TTL_MS } = {}) {
    const now = Date.now();
    const exp = Math.min(now + ttlMs, lic.expiresAt || Number.MAX_SAFE_INTEGER);
    return { token: this.signToken({ lid: lic.id, iat: now, exp, dev: deviceId || null }), expiresAt: exp };
  }
}

module.exports = { LicenseStore, TOKEN_TTL_MS };

if (require.main === module) {
  const args = process.argv.slice(2);
  const cmd = args[0] || 'help';
  const opts = {};
  for (let i = 1; i < args.length; i++) {
    if (args[i].startsWith('--')) { opts[args[i].slice(2)] = args[i + 1] && !args[i + 1].startsWith('--') ? args[++i] : true; }
  }
  const dataRoot = opts.data || process.env.DATA_DIR || path.join(__dirname, '..', '.run', 'data');
  const store = new LicenseStore(dataRoot);
  if (cmd === 'issue') {
    const days = opts.days != null ? Number(opts.days) : 30;
    const { key, record } = store.issue({ label: opts.label || '', days, note: opts.note || '' });
    console.log(JSON.stringify({ key, license: record }, null, 2));
  } else if (cmd === 'list') {
    console.log(JSON.stringify(store.licenses.map(item => ({ id: item.id, label: item.label, createdAt: item.createdAt, expiresAt: item.expiresAt, revoked: item.revoked })), null, 2));
  } else if (cmd === 'revoke') {
    if (!opts.id) { console.error('usage: node licenses.cjs revoke --id <licenseId>'); process.exitCode = 1; }
    else { const lic = store.revoke(opts.id); console.log(JSON.stringify(lic ? { revoked: true, id: lic.id } : { revoked: false })); }
  } else {
    console.log('usage: node server/licenses.cjs <issue|list|revoke> [--label x] [--days N] [--data dir] [--id id]');
  }
}
