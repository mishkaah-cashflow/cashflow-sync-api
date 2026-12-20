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

const groups = new Map(); // gid -> group state
const writeQueue = new Map(); // gid -> promise chain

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
  if (!DATASET) return null;
  const response = await hfFetch(`${API}/datasets/${DATASET}/raw/main/${datasetPath(gid)}`);
  if (!response.ok) return null;
  const text = await response.text();
  let parsed = null;
  try { parsed = JSON.parse(text); } catch (error) { return null; }
  groups.set(gid, parsed);
  return parsed;
}

async function persist(group) {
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
    throw new Error(`dataset commit failed ${response.status}: ${detail}`);
  }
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
      const gid = rand(12);
      const group = newGroupState(gid);
      const { device, token } = newDevice(body.deviceName);
      group.devices.push(device);
      group.adminDeviceId = device.id;
      groups.set(gid, group);
      await serialize(gid, () => persist(group));
      return send(res, 201, { groupId: gid, deviceId: device.id, deviceToken: token, admin: true });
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
      serialize(gid, () => persist(group)).catch(() => {});
      return undefined;
    }

    if (match) {
      const gid = match[1];
      const rest = match[2] || '';
      const group = await loadGroup(gid);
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
        serialize(gid, async () => {
          await persist(group);
          await writePairIndex(code, gid, pair.expiresAt);
        }).catch(() => {});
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
        serialize(gid, () => persist(group)).catch(() => {});
        return undefined;
      }

      // دفع أحداث مشفّرة (idempotent بالمُعرِّف)
      if (rest === 'events' && req.method === 'POST') {
        const body = await readJson(req);
        const list = Array.isArray(body.events) ? body.events.slice(0, MAX_EVENTS) : [];
        return serialize(gid, async () => {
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
          if (accepted.length) await persist(group);
          return send(res, 200, { accepted, lastSeq: group.events.length });
        });
      }

      if (rest === 'events' && req.method === 'GET') {
        const since = Math.max(0, Number(url.searchParams.get('since') || 0));
        const events = group.events.filter((event) => event.seq > since).slice(0, 1000);
        return send(res, 200, { events, lastSeq: group.events.length });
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

const groups = new Map(); // gid -> group state
const writeQueue = new Map(); // gid -> promise chain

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
  if (!DATASET) return null;
  const response = await hfFetch(`${API}/datasets/${DATASET}/raw/main/${datasetPath(gid)}`);
  if (!response.ok) return null;
  const text = await response.text();
  let parsed = null;
  try { parsed = JSON.parse(text); } catch (error) { return null; }
  groups.set(gid, parsed);
  return parsed;
}

async function persist(group) {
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
    throw new Error(`dataset commit failed ${response.status}: ${detail}`);
  }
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
      const gid = rand(12);
      const group = newGroupState(gid);
      const { device, token } = newDevice(body.deviceName);
      group.devices.push(device);
      group.adminDeviceId = device.id;
      groups.set(gid, group);
      await serialize(gid, () => persist(group));
      return send(res, 201, { groupId: gid, deviceId: device.id, deviceToken: token, admin: true });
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
      serialize(gid, () => persist(group)).catch(() => {});
      return undefined;
    }

    if (match) {
      const gid = match[1];
      const rest = match[2] || '';
      const group = await loadGroup(gid);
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
        serialize(gid, async () => {
          await persist(group);
          await writePairIndex(code, gid, pair.expiresAt);
        }).catch(() => {});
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
        serialize(gid, () => persist(group)).catch(() => {});
        return undefined;
      }

      // دفع أحداث مشفّرة (idempotent بالمُعرِّف)
      if (rest === 'events' && req.method === 'POST') {
        const body = await readJson(req);
        const list = Array.isArray(body.events) ? body.events.slice(0, MAX_EVENTS) : [];
        return serialize(gid, async () => {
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
          if (accepted.length) await persist(group);
          return send(res, 200, { accepted, lastSeq: group.events.length });
        });
      }

      if (rest === 'events' && req.method === 'GET') {
        const since = Math.max(0, Number(url.searchParams.get('since') || 0));
        const events = group.events.filter((event) => event.seq > since).slice(0, 1000);
        return send(res, 200, { events, lastSeq: group.events.length });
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
          await persist(group);
          return send(res, 200, { ok: true, deviceId: target.id });
        });
      }

      if (rest === 'state' && req.method === 'GET') {
        return send(res, 200, { lastSeq: group.events.length, devices: group.devices.length, activeDevices: group.devices.filter((d) => !d.revoked).length, createdAt: group.createdAt });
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

async function findGroupByCode(code) {
  if (codeIndex.has(code)) return codeIndex.get(code);
  if (!DATASET) return null;
  const response = await hfFetch(`${API}/datasets/${DATASET}/raw/main/pairs/${code}.json`);
  if (!response.ok) return null;
  try {
    const row = JSON.parse(await response.text());
    if (!row || !row.gid) return null;
    if (row.expiresAt && new Date(row.expiresAt).getTime() < Date.now()) return null;
    codeIndex.set(code, row.gid);
    return row.gid;
  } catch (error) { return null; }
}

const codeIndex = new Map(); // code -> gid (ذاكرة فقط، والأصل في التخزين)

server.listen(PORT, () => {
  console.log(`cashflow-sync listening on ${PORT} (dataset: ${DATASET ? 'yes' : 'memory'})`);
});
