
const CODE_RE = /^MW-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/;
const MAX_TS_SKEW_MS = 10 * 60 * 1000; // 10 minutes
const RL_WINDOW_MS = 60 * 1000;        // 1 minute
const MAX_REQ_PER_IP_MIN = 10;
const MAX_NEW_PER_IP_MIN = 5;
const MAX_ADMIN_PER_IP_MIN = 30;
const MAX_GLOBAL_TG_MIN = 25;

const ipReqMap = new Map();
const ipNewMap = new Map();
const ipAdminMap = new Map();
let globalTgWinStart = 0;
let globalTgCount = 0;
const CRASH_DEDUP_MS = 10 * 60 * 1000; // 10 minutes per device+fingerprint
const MAX_CRASH_BODY = 16384;          // 16 KB max crash payload
const crashFpMap = new Map();

function hitWindowLimit(map, key, maxCount, now) {
  let rec = map.get(key);
  if (!rec || (now - rec.t) >= RL_WINDOW_MS) {
    rec = { t: now, c: 1 };
    map.set(key, rec);
    if (map.size > 2000) {
      for (const [k, v] of map) {
        if ((now - v.t) >= RL_WINDOW_MS) map.delete(k);
      }
      if (map.size > 2000) {
        for (const k of map.keys()) {
          map.delete(k);
          if (map.size <= 1800) break;
        }
      }
    }
    return false;
  }
  rec.c += 1;
  return rec.c > maxCount;
}

function allowGlobalTelegram(now) {
  if ((now - globalTgWinStart) >= RL_WINDOW_MS) {
    globalTgWinStart = now;
    globalTgCount = 1;
    return true;
  }
  if (globalTgCount >= MAX_GLOBAL_TG_MIN) return false;
  globalTgCount += 1;
  return true;
}

const KV_TOUCH_INTERVAL_MS = 72 * 3600 * 1000; // 72h to protect Cloudflare KV free-tier write quota

function safeEq(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length === 0 || b.length === 0) return false;
  const len = Math.max(a.length, b.length);
  let d = a.length ^ b.length;
  for (let i = 0; i < len; i++) {
    d |= ((a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0));
  }
  return d === 0;
}

async function verifyHmac(secret, msg, hexSig) {
  if (!secret || typeof hexSig !== 'string' || !/^[0-9a-f]{64}$/i.test(hexSig)) return false;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
  let diff = 0;
  for (let i = 0; i < 32; i++) {
    const b = parseInt(hexSig.slice(i * 2, i * 2 + 2), 16);
    diff |= (mac[i] ^ b);
  }
  return diff === 0;
}

function cleanStr(v, maxLen) {
  return String(v || '').replace(/[\r\n\t\x00-\x1f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, maxLen);
}

function escHtml(s) {
  return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function fmtSyriaTime(ms) {
  const d = new Date(ms + 3 * 3600 * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
}

async function sendTelegramAlert(env, rec) {
  if (!env.TG_BOT_TOKEN || !env.TG_CHAT_ID) return false;
  const text =
    `📱 <b>جهاز جديد فتح تطبيق عالم الصيانة VPN</b>\n\n` +
    `👤 <b>الموبايل:</b> ${escHtml(rec.n || 'غير معروف')}\n` +
    `🔧 <b>الموديل:</b> ${escHtml(rec.m || '-')} (Android ${escHtml(rec.a || '?')})\n` +
    `🔑 <b>كود الجهاز:</b> <code>${escHtml(rec.c)}</code>\n` +
    `📦 <b>الإصدار:</b> v${escHtml(rec.v || '?')}\n` +
    `🕒 <b>الوقت:</b> ${escHtml(fmtSyriaTime(rec.fs))} (سوريا)\n\n` +
    `💡 اضغط على الكود أعلاه لنسخه فوراً.`;
  const resp = await fetch(`https://api.telegram.org/bot${env.TG_BOT_TOKEN}/sendMessage`, {
    method: 'POST',
    ...(typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function' ? { signal: AbortSignal.timeout(10000) } : {}),
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: env.TG_CHAT_ID,
      text,
      parse_mode: 'HTML',
      disable_web_page_preview: true
    })
  });
  return resp.ok;
}

function trimForTelegram(s, maxChars) {
  const txt = String(s || '');
  if (txt.length <= maxChars) return txt;
  return txt.slice(0, maxChars) + '\n... [truncated]';
}

async function sendTelegramCrashAlert(env, rec) {
  if (!env.TG_BOT_TOKEN || !env.TG_CHAT_ID) return false;
  const header =
    `🚨 <b>تنبيه كراش في MW VPN (${escHtml(rec.kind)})</b>\n\n` +
    `🔑 <b>كود الجهاز:</b> <code>${escHtml(rec.code)}</code>\n` +
    `📦 <b>الإصدار:</b> ${escHtml(rec.ver)}\n` +
    `📱 <b>الجهاز:</b> ${escHtml(rec.model || '-')} | Android ${escHtml(rec.android || '?')} (${escHtml(rec.abi || '?')})\n` +
    `🧵 <b>الخيط:</b> <code>${escHtml(rec.thread || '-')}</code>\n` +
    `🌐 <b>حالة النفق:</b> <code>${escHtml(rec.vpn || '-')}</code>\n` +
    `🧬 <b>البصمة:</b> <code>${escHtml(rec.fp)}</code>\n` +
    `🕒 <b>الوقت:</b> ${escHtml(fmtSyriaTime(rec.crash_ts))} (سوريا)\n\n`;
  let maxRaw = 2400;
  let escapedTrace = escHtml(trimForTelegram(rec.trace || '', maxRaw));
  while ((header.length + escapedTrace.length + 11) > 4000 && maxRaw > 400) {
    maxRaw -= 300;
    escapedTrace = escHtml(trimForTelegram(rec.trace || '', maxRaw));
  }
  const text = `${header}<pre>${escapedTrace}</pre>`;
  const resp = await fetch(`https://api.telegram.org/bot${env.TG_BOT_TOKEN}/sendMessage`, {
    method: 'POST',
    ...(typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function' ? { signal: AbortSignal.timeout(10000) } : {}),
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: env.TG_CHAT_ID,
      text,
      parse_mode: 'HTML',
      disable_web_page_preview: true
    })
  });
  return resp.ok;
}

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}

// MW_PHASE2_BEACON_TELEMETRY_V1: Anonymized Regional RTT/Success Telemetry (KV-Coalesced every 5m)
const TEL_KV_KEY = 'tel:summary:v1';
const TEL_FLUSH_INTERVAL_MS = 5 * 60 * 1000;
const TEL_CACHE_TTL_MS = 60 * 1000;
const TEL_TTL_SEC = 72 * 3600;
const TEL_MAX_BODY = 4096;
const TEL_MAX_ITEMS = 25;
const TEL_MAX_CCS = 80;
const TEL_MAX_HOSTS = 400;
const TEL_EMA_ALPHA = 0.22;
let _telCache = null;
let _telLoadedAt = 0;
let _telLastFlush = 0;
let _telDirty = false;

async function loadTelState(env, nowMs) {
  if (_telCache && typeof _telCache === 'object' && (_telDirty || (nowMs - _telLoadedAt) < TEL_CACHE_TTL_MS)) {
    return _telCache;
  }
  try {
    const stored = await env.DEVICES_KV.get(TEL_KV_KEY, 'json');
    if (stored && typeof stored === 'object' && stored.cc && stored.hosts) {
      _telCache = { v: 1, updated_at: Number(stored.updated_at || 0), samples: Number(stored.samples || 0), cc: stored.cc, hosts: stored.hosts };
      _telLoadedAt = nowMs;
      return _telCache;
    }
  } catch (_) {}
  if (!_telCache) {
    _telCache = { v: 1, updated_at: 0, samples: 0, cc: {}, hosts: {} };
  }
  _telLoadedAt = nowMs;
  return _telCache;
}

function pruneTelMap(mapObj, maxEntries, nowSec) {
  for (const [k, v] of Object.entries(mapObj)) {
    const ts = Number(v?.ts || 0);
    if (!v || typeof v !== 'object' || (ts > 0 && nowSec > 0 && (nowSec - ts) > TEL_TTL_SEC)) {
      delete mapObj[k];
    }
  }
  const entries = Object.entries(mapObj);
  if (entries.length <= maxEntries) return;
  entries.sort((a, b) => (Number(a[1]?.ts || 0) - Number(b[1]?.ts || 0)) || (Number(a[1]?.n || 0) - Number(b[1]?.n || 0)));
  const drop = entries.length - maxEntries;
  for (let i = 0; i < drop; i++) delete mapObj[entries[i][0]];
}

function updateEmaBucket(mapObj, key, rtt, okVal, nowSec) {
  const cur = mapObj[key];
  const validRtt = (okVal === 1 && rtt > 0) ? rtt : 0;
  if (!cur || typeof cur !== 'object') {
    mapObj[key] = { n: 1, rtt: Math.round(validRtt), ok: Number(okVal.toFixed(3)), ts: nowSec };
    return;
  }
  const n = Math.min(100000, Number(cur.n || 0) + 1);
  const a = n <= 4 ? (1 / n) : TEL_EMA_ALPHA;
  const prevRtt = Number(cur.rtt || 0);
  const newRtt = validRtt > 0 ? Math.round(prevRtt > 0 ? ((prevRtt * (1 - a)) + (validRtt * a)) : validRtt) : Math.round(prevRtt);
  const newOk = Number(((Number(cur.ok || 0) * (1 - a)) + (okVal * a)).toFixed(3));
  mapObj[key] = { n, rtt: newRtt, ok: newOk, ts: nowSec };
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const now = Date.now();
    const clientIp = request.headers.get('CF-Connecting-IP') || 'unknown';

    if (request.method === 'POST' && path === '/v1/checkin') {
      if (hitWindowLimit(ipReqMap, clientIp, MAX_REQ_PER_IP_MIN, now)) {
        return jsonResp({ ok: false, err: 'rate_limited' }, 429);
      }

      let body;
      try {
        const txt = await request.text();
        if (txt.length > 2048) return jsonResp({ ok: false, err: 'too_large' }, 413);
        body = JSON.parse(txt);
      } catch (_) {
        return jsonResp({ ok: false, err: 'bad_json' }, 400);
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return jsonResp({ ok: false, err: 'bad_json' }, 400);
      }

      const code = cleanStr(body.code, 24).toUpperCase();
      if (!CODE_RE.test(code)) return jsonResp({ ok: false, err: 'bad_code' }, 400);

      const tsStr = String(body.ts || '').trim();
      const tsNum = Number(tsStr);
      if (!/^\d{13}$/.test(tsStr) || !Number.isFinite(tsNum) || Math.abs(now - tsNum) > MAX_TS_SKEW_MS) {
        return jsonResp({ ok: false, err: 'bad_ts' }, 403);
      }

      const name = cleanStr(body.name, 64);
      const model = cleanStr(body.model, 64);
      const android = cleanStr(body.android, 16);
      const ver = cleanStr(body.ver, 20);
      const sig = String(body.sig || '').trim().toLowerCase();

      const canonical = `MW_BEACON_V1|${code}|${name}|${model}|${android}|${ver}|${tsStr}`;
      const valid = await verifyHmac(env.APP_HMAC_SECRET, canonical, sig);
      if (!valid) return jsonResp({ ok: false, err: 'bad_sig' }, 403);

      const kvKey = 'dev:' + code;
      const existing = await env.DEVICES_KV.get(kvKey, 'json');

      if (!existing) {
        if (hitWindowLimit(ipNewMap, clientIp, MAX_NEW_PER_IP_MIN, now)) {
          return jsonResp({ ok: false, err: 'rate_limited' }, 429);
        }
        const rec = {
          c: code,
          n: name || model || 'Android Device',
          m: model || name || '',
          a: android || '?',
          v: ver || '1.0.0',
          fs: now,
          ls: now,
          cnt: 1
        };
        let kvOk = true;
        try {
          await env.DEVICES_KV.put(kvKey, JSON.stringify(rec), { metadata: rec });
        } catch (_) {
          kvOk = false;
        }
        let tgOk = false;
        if (allowGlobalTelegram(now)) {
          try {
            tgOk = await sendTelegramAlert(env, rec);
          } catch (_) {}
        }
        return jsonResp({ ok: true, is_new: true, tg: tgOk, kv: kvOk });
      } else {
        const needUpdate = (now - (existing.ls || 0)) > KV_TOUCH_INTERVAL_MS
          || (name && name !== existing.n)
          || (ver && ver !== existing.v);
        if (needUpdate) {
          const updated = {
            c: code,
            n: name || existing.n || model,
            m: model || existing.m || '',
            a: android || existing.a || '?',
            v: ver || existing.v || '1.0.0',
            fs: existing.fs || now,
            ls: now,
            cnt: (existing.cnt || 1) + 1
          };
          ctx.waitUntil(env.DEVICES_KV.put(kvKey, JSON.stringify(updated), { metadata: updated }).catch(() => {}));
        }
        return jsonResp({ ok: true, is_new: false });
      }
    }

    if (request.method === 'POST' && path === '/v1/crash') {
      if (hitWindowLimit(ipReqMap, clientIp, MAX_REQ_PER_IP_MIN, now)) {
        return jsonResp({ ok: false, err: 'rate_limited' }, 429);
      }

      let body;
      try {
        const txt = await request.text();
        if (txt.length > MAX_CRASH_BODY) return jsonResp({ ok: false, err: 'too_large' }, 413);
        body = JSON.parse(txt);
      } catch (_) {
        return jsonResp({ ok: false, err: 'bad_json' }, 400);
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return jsonResp({ ok: false, err: 'bad_json' }, 400);
      }

      const codeRaw = String(body.code ?? '').trim();
      const verRaw = String(body.ver ?? '').trim();
      const fpRaw = String(body.fp ?? '').trim();
      const tsStr = String(body.ts ?? '').trim();
      const sig = String(body.sig ?? '').trim().toLowerCase();

      const tsNum = Number(tsStr);
      if (!/^\d{13}$/.test(tsStr) || !Number.isFinite(tsNum) || Math.abs(now - tsNum) > MAX_TS_SKEW_MS) {
        return jsonResp({ ok: false, err: 'bad_ts' }, 403);
      }
      if (!/^[0-9a-f]{16}$/i.test(fpRaw) || codeRaw.length === 0 || codeRaw.length > 32 || verRaw.length > 48) {
        return jsonResp({ ok: false, err: 'bad_fields' }, 400);
      }

      const canonical = `MW_CRASH_V1|${codeRaw}|${verRaw}|${fpRaw}|${tsStr}`;
      const valid = await verifyHmac(env.APP_HMAC_SECRET, canonical, sig);
      if (!valid) return jsonResp({ ok: false, err: 'bad_sig' }, 403);

      const crashKey = `${codeRaw}|${fpRaw.toLowerCase()}`;
      const prevAt = crashFpMap.get(crashKey);
      if (prevAt && (now - prevAt) < CRASH_DEDUP_MS) {
        return jsonResp({ ok: true, dedup: true });
      }

      const rawCrashTs = Number(body.crash_ts);
      const crashTs = (Number.isFinite(rawCrashTs) && rawCrashTs > 1_000_000_000_000) ? rawCrashTs : now;
      const rec = {
        kind: cleanStr(body.kind || 'FATAL', 48) || 'FATAL',
        code: cleanStr(codeRaw, 32),
        ver: cleanStr(verRaw || 'unknown', 48),
        model: cleanStr(body.model, 64),
        android: cleanStr(body.android, 32),
        abi: cleanStr(body.abi, 24),
        thread: cleanStr(body.thread, 64),
        vpn: cleanStr(body.vpn, 128),
        fp: fpRaw.toLowerCase(),
        crash_ts: crashTs,
        trace: String(body.trace ?? '').slice(0, 4000)
      };

      if (!allowGlobalTelegram(now)) {
        return jsonResp({ ok: false, err: 'tg_rate_limited' }, 429);
      }

      let tgOk = false;
      try {
        tgOk = await sendTelegramCrashAlert(env, rec);
      } catch (_) {}

      if (!tgOk) {
        return jsonResp({ ok: false, err: 'tg_failed' }, 502);
      }

      crashFpMap.set(crashKey, now);
      if (crashFpMap.size > 1000) {
        for (const [k, t] of crashFpMap) {
          if ((now - t) >= CRASH_DEDUP_MS) crashFpMap.delete(k);
        }
        if (crashFpMap.size > 1000) {
          for (const k of crashFpMap.keys()) {
            crashFpMap.delete(k);
            if (crashFpMap.size <= 800) break;
          }
        }
      }
      return jsonResp({ ok: true, tg: true });
    }

    if (path === '/v1/admin/devices' && request.method === 'GET') {
      if (hitWindowLimit(ipAdminMap, clientIp, MAX_ADMIN_PER_IP_MIN, now)) {
        return jsonResp({ ok: false, err: 'rate_limited' }, 429);
      }
      const admKey = request.headers.get('X-Admin-Key') || '';
      if (!safeEq(admKey, env.ADMIN_API_SECRET || '')) {
        return jsonResp({ ok: false, err: 'unauthorized' }, 401);
      }
      const devices = [];
      let cursor = url.searchParams.get('cursor') || undefined;
      let nextCursor = null;
      for (let page = 0; page < 25; page++) {
        const res = await env.DEVICES_KV.list({ prefix: 'dev:', limit: 1000, cursor });
        for (const k of res.keys) {
          if (k.metadata && k.metadata.c) {
            devices.push(k.metadata);
          }
        }
        if (res.list_complete || !res.cursor) {
          nextCursor = null;
          break;
        }
        cursor = res.cursor;
        nextCursor = res.cursor;
      }
      devices.sort((a, b) => (b.fs || 0) - (a.fs || 0));
      return jsonResp({ ok: true, count: devices.length, next_cursor: nextCursor, devices });
    }

    if (path === '/v1/admin/delete' && request.method === 'POST') {
      if (hitWindowLimit(ipAdminMap, clientIp, MAX_ADMIN_PER_IP_MIN, now)) {
        return jsonResp({ ok: false, err: 'rate_limited' }, 429);
      }
      const admKey = request.headers.get('X-Admin-Key') || '';
      if (!safeEq(admKey, env.ADMIN_API_SECRET || '')) {
        return jsonResp({ ok: false, err: 'unauthorized' }, 401);
      }
      let body;
      try { body = await request.json(); } catch (_) { return jsonResp({ ok: false }, 400); }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return jsonResp({ ok: false, err: 'bad_json' }, 400);
      }
      const code = cleanStr(body.code, 24).toUpperCase();
      if (!CODE_RE.test(code)) return jsonResp({ ok: false, err: 'bad_code' }, 400);
      await env.DEVICES_KV.delete('dev:' + code);
      return jsonResp({ ok: true, deleted: code });
    }

    if (request.method === 'POST' && path === '/v1/telemetry') {
      if (hitWindowLimit(ipReqMap, clientIp, MAX_REQ_PER_IP_MIN, now)) {
        return jsonResp({ ok: false, err: 'rate_limited' }, 429);
      }
      let body;
      try {
        const txt = await request.text();
        if (txt.length > TEL_MAX_BODY) return jsonResp({ ok: false, err: 'too_large' }, 413);
        body = JSON.parse(txt);
      } catch (_) {
        return jsonResp({ ok: false, err: 'bad_json' }, 400);
      }
      if (!body || typeof body !== 'object' || !Array.isArray(body.items) || body.items.length === 0) {
        return jsonResp({ ok: false, err: 'bad_items' }, 400);
      }
      const code = cleanStr(body.code, 24).toUpperCase();
      if (!CODE_RE.test(code)) return jsonResp({ ok: false, err: 'bad_code' }, 400);
      const tsStr = String(body.ts || '').trim();
      const tsNum = Number(tsStr);
      if (!/^\d{13}$/.test(tsStr) || !Number.isFinite(tsNum) || Math.abs(now - tsNum) > MAX_TS_SKEW_MS) {
        return jsonResp({ ok: false, err: 'bad_ts' }, 403);
      }
      const sig = String(body.sig || '').trim().toLowerCase();
      const canonical = `MW_TEL_V1|${code}|${body.items.length}|${tsStr}`;
      const valid = await verifyHmac(env.APP_HMAC_SECRET, canonical, sig);
      if (!valid) return jsonResp({ ok: false, err: 'bad_sig' }, 403);
      const st = await loadTelState(env, now);
      const nowSec = Math.floor(now / 1000);
      let accepted = 0;
      for (const rawIt of body.items.slice(0, TEL_MAX_ITEMS)) {
        if (!rawIt || typeof rawIt !== 'object') continue;
        const cc = String(rawIt.cc || '').trim().toUpperCase();
        const hh = String(rawIt.hh || '').trim().toLowerCase();
        const okVal = rawIt.ok ? 1 : 0;
        const rttRaw = Number(rawIt.rtt || 0);
        const rtt = (Number.isFinite(rttRaw) && rttRaw > 0 && rttRaw <= 10000) ? rttRaw : 0;
        if (!/^[A-Z]{2}$/.test(cc) || cc === 'IL') continue;
        updateEmaBucket(st.cc, cc, rtt, okVal, nowSec);
        if (/^[0-9a-f]{12}$/.test(hh)) {
          updateEmaBucket(st.hosts, hh, rtt, okVal, nowSec);
        }
        accepted += 1;
      }
      if (accepted > 0) {
        st.samples = Number(st.samples || 0) + accepted;
        st.updated_at = nowSec;
        pruneTelMap(st.cc, TEL_MAX_CCS, nowSec);
        pruneTelMap(st.hosts, TEL_MAX_HOSTS, nowSec);
        _telDirty = true;
        if ((now - _telLastFlush) >= TEL_FLUSH_INTERVAL_MS) {
          _telLastFlush = now;
          _telDirty = false;
          ctx.waitUntil(env.DEVICES_KV.put(TEL_KV_KEY, JSON.stringify(st), { expirationTtl: TEL_TTL_SEC }).catch(() => { _telDirty = true; }));
        }
      }
      return jsonResp({ ok: true, accepted });
    }

    if (request.method === 'GET' && path === '/v1/telemetry/summary') {
      if (hitWindowLimit(ipReqMap, clientIp, MAX_REQ_PER_IP_MIN, now)) {
        return jsonResp({ ok: false, err: 'rate_limited' }, 429);
      }
      const st = await loadTelState(env, now);
      const nowSec = Math.floor(now / 1000);
      pruneTelMap(st.cc, TEL_MAX_CCS, nowSec);
      pruneTelMap(st.hosts, TEL_MAX_HOSTS, nowSec);
      return new Response(JSON.stringify({ ok: true, v: 1, updated_at: st.updated_at, samples: st.samples, cc: st.cc, hosts: st.hosts }), {
        status: 200,
        headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=60' }
      });
    }

    return new Response('Welcome to nginx!', {
      status: 200,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' }
    });
  }
};
