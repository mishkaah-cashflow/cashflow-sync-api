/* CashFlow sync API: opaque ciphertext storage for paired devices.
   The server never sees wallet data, balances or names — only encrypted blobs,
   device tokens (hashed) and sequence numbers. Persistence is a private
   Hugging Face dataset so it survives Space restarts. */

import http from 'node:http';
import crypto from 'node:crypto';

const PORT = Number(process.env.PORT || 7860);
const HF_TOKEN = process.env.HF_TOKEN || '';
const DATASET = process.env.HF_DATASET || '';
const API = 'https://huggingface.co/api';
const MAX_BODY = 1_000_000;
const MAX_EVENTS = 500;
const PAIR_TTL_MS = 10 * 60 * 1000;
const CODE_TTL_MS = 10 * 60 * 1000;

const PERSIST_DELAY_MS = Number(process.env.PERSIST_DELAY_MS || 20000);
const STORE_DIR = process.env.STORE_DIR || '';

const groups = new Map(); // gid -> group state
const writeQueue = new Map(); // gid -> promise chain
const dirtyTimers = new Map(); // gid -> timer
const persisting = new Set(); // gid -> write in flight

const now = () => new Date().toISOString();
const rand = (bytes = 24) => crypto.randomBytes(bytes).toString('base64url');
const hashToken = (token, salt) => crypto.createHash('sha256').update(salt + ':' + token).digest('hex');

function safeEqual(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

/* ------------------------------ persistence ------------------------------ */

function datasetPath(gid) { return `groups/${gid}.json`; }

async function hfFetch(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: { Authorization: `Bearer ${HF_TOKEN}`, ...(options.headers || {}) },
  });
  return response;
}

async function loadGroup(gid) {
  if (groups.has(gid)) return groups.get(gid);
  // نسخة محلية على القرص: تنجّي المجموعة لو إعادة تشغيل حصلت قبل الحفظ على التخزين
  try {
    const fs = await import('node:fs/promises');
    const cached = JSON.parse(await fs.readFile(`/tmp/cashflow-groups/${gid}.json`, 'utf8'));
    if (cached && cached.gid === gid) { groups.set(gid, cached); return cached; }
  } catch (error) { /* مفيش نسخة محلية */ }
  if (STORE_DIR) {
    try {
      const fs = await import('node:fs/promises');
      const parsed = JSON.parse(await fs.readFile(`${STORE_DIR}/${gid}.json`, 'utf8'));
      groups.set(gid, parsed);
      return parsed;
    } catch (error) { return null; }
  }
  if (!DATASET) return null;
  let lastError = null;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      const response = await hfFetch(`${API}/datasets/${DATASET}/raw/main/${datasetPath(gid)}`);
      if (response.status === 404) return null; // المجموعة فعلًا مش موجودة
      if (!response.ok) {
        lastError = new Error(`storage read failed ${response.status}`);
        lastError.status = response.status;
      } else {
        const parsed = JSON.parse(await response.text());
        groups.set(gid, parsed);
        return parsed;
      }
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 400 * (attempt + 1)));
  }
  // التخزين مش متاح: ما نرجّعش «مش موجودة»، ده خطأ مؤقت
  const error = new Error('storage_unavailable');
  error.storage = true;
  error.detail = lastError ? String(lastError.message || lastError) : '';
  throw error;
}

/** يتأكد إن المجموعة اتقرأت من التخزين فعلًا بعد الكتابة */
async function verifyStored(gid) {
  if (STORE_DIR) {
    try {
      const fs = await import('node:fs/promises');
      const parsed = JSON.parse(await fs.readFile(`${STORE_DIR}/${gid}.json`, 'utf8'));
      return parsed && parsed.gid === gid;
    } catch (error) { return false; }
  }
  if (!DATASET) return true; // وضع الذاكرة (اختبارات)
  for (let attempt = 0; attempt < 4; attempt += 1) {
    try {
      const response = await hfFetch(`${API}/datasets/${DATASET}/raw/main/${datasetPath(gid)}`);
      if (response.ok) {
        const parsed = JSON.parse(await response.text());
        if (parsed && parsed.gid === gid) return true;
      }
    } catch (error) { /* نحاول تاني */ }
    await new Promise((resolve) => setTimeout(resolve, 800 * (attempt + 1)));
  }
  return false;
}

async function persist(group) {
  // نسخة محلية سريعة (تنجّي من إعادة تشغيل قبل وصول الكتابة للتخزين)
  try {
    const fs = await import('node:fs/promises');
    await fs.mkdir('/tmp/cashflow-groups', { recursive: true });
    await fs.writeFile(`/tmp/cashflow-groups/${group.gid}.json`, JSON.stringify(group), 'utf8');
  } catch (error) { /* القرص مش متاح */ }
  if (STORE_DIR) {
    const fs = await import('node:fs/promises');
    await fs.mkdir(STORE_DIR, { recursive: true });
    await fs.writeFile(`${STORE_DIR}/${group.gid}.json`, JSON.stringify(group), 'utf8');
    return;
  }
  if (!DATASET) return;
  const content = Buffer.from(JSON.stringify(group), 'utf8').toString('base64');
  const header = JSON.stringify({ key: 'header', value: { summary: `cashflow sync ${group.gid} seq ${group.events.length}`, description: '' } });
  const fileLine = JSON.stringify({ key: 'file', value: { path: datasetPath(group.gid), encoding: 'base64', content } });
  const body = `${header}\n${fileLine}\n`;
  const response = await hfFetch(`${API}/datasets/${DATASET}/commit/main`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-ndjson' },
    body,
  });
  if (!response.ok) {
    const detail = (await response.text()).slice(0, 300);
    const error = new Error(`dataset commit failed ${response.status}: ${detail}`);
    error.status = response.status;
    throw error;
  }
}

function schedulePersist(gid) {
  if (dirtyTimers.has(gid)) return;
  const timer = setTimeout(() => { dirtyTimers.delete(gid); runPersist(gid); }, PERSIST_DELAY_MS);
  if (timer.unref) timer.unref();
  dirtyTimers.set(gid, timer);
}

async function runPersist(gid) {
  const group = groups.get(gid);
  if (!group) return;
  if (persisting.has(gid)) { schedulePersist(gid); return; }
  persisting.add(gid);
  const covered = group.events.length;
  try {
    await persist(group);
    group.durableSeq = covered;
  } catch (error) {
    // حد التخزين اليومي (429) أو أي عطل مؤقت: نحاول تاني بعد فترة أطول،
    // والبيانات بتفضل في الذاكرة والعميل بيعيد الإرسال لحد ما تتأكد.
    const wait = error && error.status === 429 ? 120000 : PERSIST_DELAY_MS * 2;
    if (dirtyTimers.has(gid)) { clearTimeout(dirtyTimers.get(gid)); dirtyTimers.delete(gid); }
    const timer = setTimeout(() => { dirtyTimers.delete(gid); runPersist(gid); }, wait);
    if (timer.unref) timer.unref();
    dirtyTimers.set(gid, timer);
  } finally {
    persisting.delete(gid);
  }
  if (group.events.length > covered) schedulePersist(gid);
}

function serialize(gid, work) {
  const previous = writeQueue.get(gid) || Promise.resolve();
  const run = previous.then(work, work);
  writeQueue.set(gid, run.catch(() => {}));
  return run;
}

/* ------------------------------ helpers ------------------------------ */

function send(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'content-type, authorization',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) { reject(new Error('body too large')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch (error) { reject(new Error('bad json')); }
    });
    req.on('error', reject);
  });
}

function deviceFromAuth(group, req) {
  const header = String(req.headers.authorization || '');
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return null;
  const device = group.devices.find((d) => !d.revoked && safeEqual(d.tokenHash, hashToken(token, d.salt)));
  return device || null;
}

function newDevice(name) {
  const token = rand(32);
  const salt = rand(16);
  return {
    device: { id: `dev-${rand(9)}`, name: String(name || 'جهاز').slice(0, 60), salt, tokenHash: hashToken(token, salt), createdAt: now(), lastSeen: now(), revoked: false },
    token,
  };
}

function newGroupState(gid) {
  return { v: 1, gid, createdAt: now(), adminDeviceId: '', devices: [], events: [], pairs: [] };
}

function prunePairs(group) {
  const cutoff = Date.now();
  group.pairs = group.pairs.filter((pair) => new Date(pair.expiresAt).getTime() > cutoff);
}

/* ------------------------------- routing ------------------------------- */

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') return send(res, 204, {});
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const path = url.pathname.replace(/\/+$/, '') || '/';

  try {
    if (path === '/health') {
      return send(res, 200, { ok: true, service: 'cashflow-sync', version: 1, storage: DATASET ? 'dataset' : 'memory', groups: groups.size });
    }

    // إنشاء مجموعة جديدة (الجهاز الأول = المسؤول)
    if (path === '/v1/groups' && req.method === 'POST') {
      const body = await readJson(req);
      // إنشاء آمن للتكرار: نفس requestId بيرجّع نفس المجموعة بدل ما يعمل مجموعة جديدة
      const requestId = String(body.requestId || '').slice(0, 64);
      if (requestId) {
        const existingGid = await findGroupByRequestId(requestId);
        if (existingGid) {
          const existing = await loadGroup(existingGid);
          if (existing) {
            const { device, token } = newDevice(body.deviceName);
            existing.devices.push(device);
            send(res, 200, { groupId: existing.gid, deviceId: device.id, deviceToken: token, admin: false, resumed: true });
            schedulePersist(existing.gid);
            return undefined;
          }
        }
      }
      const gid = rand(12);
      const group = newGroupState(gid);
      group.clientRequestId = requestId || '';
      const { device, token } = newDevice(body.deviceName);
      group.devices.push(device);
      group.adminDeviceId = device.id;
      groups.set(gid, group);
      // إنشاء المجموعة هو الأساس: بنستنى حفظه قبل ما نرجّع التوكن،
      // فما ينفعش الجهاز يبقى معاه توكن لمجموعة مش موجودة على التخزين.
      // ما نرجّعش توكن لمجموعة مش مضمون إنها على التخزين: نكتب، نقرأ تاني للتأكد،
      // ولو ما اتأكدتش بنحاول تاني وبنرجّع خطأ واضح بدل نجاح مش مضمون.
      let durable = false;
      for (let attempt = 0; attempt < 2 && !durable; attempt += 1) {
        try {
          await serialize(gid, () => persist(group));
          durable = await verifyStored(gid);
        } catch (error) { durable = false; }
        if (!durable) await new Promise((resolve) => setTimeout(resolve, 700));
      }
      if (!durable) {
        schedulePersist(gid);
        return send(res, 503, { error: 'durable_write_failed', groupId: gid, requestId, detail: 'the set was not confirmed on storage' });
      }
      group.durableSeq = 0;
      requestIndex.set(requestId, gid);
      if (requestId) serialize(gid, () => writeRequestIndex(requestId, gid)).catch(() => {});
      return send(res, 201, { groupId: gid, deviceId: device.id, deviceToken: token, admin: true, durable });
    }

    const match = /^\/v1\/groups\/([A-Za-z0-9_-]{6,40})(?:\/(.*))?$/.exec(path);
    const pairMatch = /^\/v1\/pair\/([A-Za-z0-9]{4,12})$/.exec(path);

    // استلام كود التزاوج (الجهاز الجديد) — قبل مسار المجموعات لأنه مسار عام
    if (pairMatch && req.method === 'POST') {
      const code = pairMatch[1].toUpperCase();
      const gid = await findGroupByCode(code);
      if (!gid) return send(res, 404, { error: 'code_not_found' });
      const group = await loadGroup(gid);
      if (!group) return send(res, 404, { error: 'code_not_found' });
      const body = await readJson(req);
      prunePairs(group);
      const pair = group.pairs.find((p) => p.code === code && !p.claimed);
      if (!pair || !pair.bundle) return send(res, 410, { error: 'code_expired' });
      const { device, token } = newDevice(body.deviceName);
      group.devices.push(device);
      pair.claimed = true;
      pair.claimedAt = now();
      send(res, 200, { groupId: gid, bundle: pair.bundle, deviceId: device.id, deviceToken: token, admin: false });
      schedulePersist(gid);
      return undefined;
    }

    if (match) {
      const gid = match[1];
      const rest = match[2] || '';
      let group = null;
      try { group = await loadGroup(gid); }
      catch (error) {
        if (error && error.storage) return send(res, 503, { error: 'storage_unavailable', detail: error.detail || '' });
        throw error;
      }
      if (!group) return send(res, 404, { error: 'group_not_found' });
      const device = deviceFromAuth(group, req);
      if (!device) return send(res, 401, { error: 'unauthorized' });
      device.lastSeen = now();
      const isAdmin = device.id === group.adminDeviceId;

      // إنشاء جلسة تزاوج (الجهاز الحالي يعرض كود)
      if (rest === 'pair-sessions' && req.method === 'POST') {
        // الكود عمره ١٠ دقايق، فالرد بيطلع فورًا والحفظ على التخزين بيكمل في الخلفية
        // (الحفظ المتزامن كان بيخلي الطلب ياخد نص دقيقة وأكتر).
        prunePairs(group);
        const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
        const pair = { code, createdAt: now(), expiresAt: new Date(Date.now() + PAIR_TTL_MS).toISOString(), bundle: '', claimed: false };
        group.pairs = group.pairs.filter((p) => p.code !== code).concat(pair);
        send(res, 201, { code, expiresAt: pair.expiresAt });
        // الفهرس في الذاكرة فورًا عشان الكود يبقى قابل للاستخدام على طول،
        // وكتابته على التخزين بتكمل في الخلفية (لو الخادم عمل restart قبل ما تخلص،
        // الكود بيضيع وعمره ١٠ دقايق أصلًا فالمستخدم بيعمل كود جديد).
        codeIndex.set(code, gid);
        schedulePersist(gid);
        return undefined;
      }

      // الجهاز الحالي يرفع الحزمة المشفّرة المرتبطة بالكود
      const bundleMatch = /^pair-sessions\/([0-9]{6})$/.exec(rest);
      if (bundleMatch && req.method === 'PUT') {
        const body = await readJson(req);
        if (!body.bundle || String(body.bundle).length > 4000) return send(res, 400, { error: 'bad_bundle' });
        const pair = group.pairs.find((p) => p.code === bundleMatch[1] && !p.claimed);
        if (!pair) return send(res, 404, { error: 'code_not_found' });
        pair.bundle = String(body.bundle);
        send(res, 200, { ok: true, expiresAt: pair.expiresAt });
        schedulePersist(gid);
        return undefined;
      }

      // دفع أحداث مشفّرة (idempotent بالمُعرِّف)
      if (rest === 'events' && req.method === 'POST') {
        const body = await readJson(req);
        const list = Array.isArray(body.events) ? body.events.slice(0, MAX_EVENTS) : [];
        // الرد بيطلع فورًا: الأحداث في الذاكرة، والحفظ على التخزين بيكمل في الخلفية
        // ومُدمج (كتابة واحدة لأحدث حالة). العميل ما بيعتبرش الحدث محفوظ غير لما
        // يشوف durableSeq وصل لرقمه، ولو ما وصلش بيعيد إرساله (والخادم بيتجاهل المكرر).
        const known = new Map(group.events.map((event) => [event.id, event.seq]));
        const accepted = [];
        for (const item of list) {
          const id = String(item.id || '').slice(0, 80);
          const ct = String(item.ct || '');
          if (!id || !ct || ct.length > 200_000) continue;
          if (known.has(id)) { accepted.push({ id, seq: known.get(id), duplicate: true }); continue; }
          const seq = group.events.length + 1;
          group.events.push({ seq, id, ct, ts: String(item.ts || now()).slice(0, 40), deviceId: device.id });
          known.set(id, seq);
          accepted.push({ id, seq, duplicate: false });
        }
        send(res, 200, { accepted, lastSeq: group.events.length, durableSeq: group.durableSeq || 0 });
        if (accepted.length) schedulePersist(gid);
        return undefined;
      }

      if (rest === 'events' && req.method === 'GET') {
        const since = Math.max(0, Number(url.searchParams.get('since') || 0));
        const events = group.events.filter((event) => event.seq > since).slice(0, 1000);
        return send(res, 200, { events, lastSeq: group.events.length, durableSeq: group.durableSeq || 0 });
      }

      if (rest === 'devices' && req.method === 'GET') {
        return send(res, 200, {
          devices: group.devices.map((d) => ({ id: d.id, name: d.name, createdAt: d.createdAt, lastSeen: d.lastSeen, revoked: Boolean(d.revoked), admin: d.id === group.adminDeviceId })),
          adminDeviceId: group.adminDeviceId,
          lastSeq: group.events.length,
        });
      }

      const revokeMatch = /^devices\/([A-Za-z0-9_-]{3,60})\/revoke$/.exec(rest);
      if (revokeMatch && req.method === 'POST') {
        if (!isAdmin) return send(res, 403, { error: 'admin_only' });
        if (revokeMatch[1] === group.adminDeviceId) return send(res, 400, { error: 'cannot_revoke_admin' });
        return serialize(gid, async () => {
          const target = group.devices.find((d) => d.id === revokeMatch[1]);
          if (!target) return send(res, 404, { error: 'device_not_found' });
          target.revoked = true;
          target.revokedAt = now();
          schedulePersist(gid);
          return send(res, 200, { ok: true, deviceId: target.id });
        });
      }

      if (rest === 'state' && req.method === 'GET') {
        return send(res, 200, { lastSeq: group.events.length, durableSeq: group.durableSeq || 0, devices: group.devices.length, activeDevices: group.devices.filter((d) => !d.revoked).length, createdAt: group.createdAt });
      }
    }

    return send(res, 404, { error: 'not_found' });
  } catch (error) {
    return send(res, 500, { error: 'server_error', detail: String(error && error.message || error).slice(0, 200) });
  }
});

/* فهرس الأكواد: ملف صغير في نفس مجموعة البيانات، عشان يفضل شغّال بعد أي إعادة تشغيل. */
async function writePairIndex(code, gid, expiresAt) {
  if (!DATASET) { codeIndex.set(code, gid); return; }
  const content = Buffer.from(JSON.stringify({ gid, expiresAt }), 'utf8').toString('base64');
  const header = JSON.stringify({ key: 'header', value: { summary: `cashflow pair code ${code.slice(0, 2)}**`, description: '' } });
  const fileLine = JSON.stringify({ key: 'file', value: { path: `pairs/${code}.json`, encoding: 'base64', content } });
  const response = await hfFetch(`${API}/datasets/${DATASET}/commit/main`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-ndjson' }, body: `${header}\n${fileLine}\n`,
  });
  if (!response.ok) {
    const detail = (await response.text()).slice(0, 300);
    throw new Error(`pair index write failed ${response.status}: ${detail}`);
  }
  codeIndex.set(code, gid);
}

const requestIndex = new Map(); // requestId -> gid

async function findGroupByRequestId(requestId) {
  if (requestIndex.has(requestId)) return requestIndex.get(requestId);
  if (STORE_DIR) {
    try {
      const fs = await import('node:fs/promises');
      const files = await fs.readdir(STORE_DIR);
      for (const file of files) {
        const parsed = JSON.parse(await fs.readFile(`${STORE_DIR}/${file}`, 'utf8'));
        if (parsed && parsed.clientRequestId === requestId) { requestIndex.set(requestId, parsed.gid); return parsed.gid; }
      }
    } catch (error) { return null; }
    return null;
  }
  if (!DATASET) return null;
  try {
    const response = await hfFetch(`${API}/datasets/${DATASET}/raw/main/requests/${requestId}.json`);
    if (!response.ok) return null;
    const row = JSON.parse(await response.text());
    if (row && row.gid) { requestIndex.set(requestId, row.gid); return row.gid; }
  } catch (error) { return null; }
  return null;
}

async function writeRequestIndex(requestId, gid) {
  if (!requestId) return;
  requestIndex.set(requestId, gid);
  if (!DATASET) return;
  try {
    const content = Buffer.from(JSON.stringify({ gid }), 'utf8').toString('base64');
    const header = JSON.stringify({ key: 'header', value: { summary: `cashflow request ${requestId.slice(0, 8)}`, description: '' } });
    const fileLine = JSON.stringify({ key: 'file', value: { path: `requests/${requestId}.json`, encoding: 'base64', content } });
    await hfFetch(`${API}/datasets/${DATASET}/commit/main`, { method: 'POST', headers: { 'Content-Type': 'application/x-ndjson' }, body: `${header}\n${fileLine}\n` });
  } catch (error) { /* الفهرس في الذاكرة يكفي لنفس العملية */ }
}

async function findGroupByCode(code) {
  if (codeIndex.has(code)) return codeIndex.get(code);
  // ما فيش ملف فهرس منفصل: الكود متسجل جوه ملف المجموعة، وبنلاقيه لو المجموعة محمّلة.
  for (const [gid, group] of groups.entries()) {
    const pair = (group.pairs || []).find((p) => p.code === code && !p.claimed);
    if (pair && new Date(pair.expiresAt).getTime() > Date.now()) { codeIndex.set(code, gid); return gid; }
  }
  return null;
}

const codeIndex = new Map(); // code -> gid (ذاكرة فقط، والأصل في التخزين)

server.listen(PORT, () => {
  console.log(`cashflow-sync listening on ${PORT} (dataset: ${DATASET ? 'yes' : 'memory'})`);
});
