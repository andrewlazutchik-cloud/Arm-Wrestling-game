const enc = new TextEncoder();
const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', ...headers } });
const cors = (origin) => ({ 'access-control-allow-origin': origin || 'null', 'access-control-allow-methods': 'GET,POST,OPTIONS', 'access-control-allow-headers': 'authorization,content-type,x-internal-key,x-setup-token', 'vary': 'Origin' });

async function hmac(keyBytes, data) {
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, data));
}
async function hkdfExpand(prk, info, length) {
  let previous = new Uint8Array(0), output = new Uint8Array(0), counter = 1;
  while (output.length < length) {
    const input = new Uint8Array(previous.length + info.length + 1);
    input.set(previous); input.set(info, previous.length); input[input.length - 1] = counter++;
    previous = await hmac(prk, input);
    const next = new Uint8Array(output.length + previous.length); next.set(output); next.set(previous, output.length); output = next;
  }
  return output.slice(0, length);
}
async function encryptPush(subscription, payload) {
  const clientPublic = unb64u(subscription.keys.p256dh);
  const authSecret = unb64u(subscription.keys.auth);
  if (clientPublic.length !== 65 || authSecret.length !== 16) throw new Error('Invalid subscription key lengths');
  const serverKeys = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const serverPublic = new Uint8Array(await crypto.subtle.exportKey('raw', serverKeys.publicKey));
  const clientKey = await crypto.subtle.importKey('raw', clientPublic, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: clientKey }, serverKeys.privateKey, 256));
  const context = new Uint8Array(enc.encode('WebPush: info\0').length + clientPublic.length + serverPublic.length);
  context.set(enc.encode('WebPush: info\0')); context.set(clientPublic, enc.encode('WebPush: info\0').length); context.set(serverPublic, enc.encode('WebPush: info\0').length + clientPublic.length);
  const prk = await hmac(authSecret, shared);
  const ikm = await hkdfExpand(prk, context, 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk2 = await hmac(salt, ikm);
  const cek = await hkdfExpand(prk2, enc.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdfExpand(prk2, enc.encode('Content-Encoding: nonce\0'), 12);
  const plain = enc.encode(JSON.stringify(payload));
  const record = new Uint8Array(plain.length + 1); record.set(plain); record[plain.length] = 2;
  const aesKey = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, aesKey, record));
  const header = new Uint8Array(16 + 4 + 1 + serverPublic.length);
  header.set(salt, 0); new DataView(header.buffer).setUint32(16, 4096, false); header[20] = serverPublic.length; header.set(serverPublic, 21);
  const body = new Uint8Array(header.length + ciphertext.length); body.set(header); body.set(ciphertext, header.length);
  return body;
}
async function vapidToken(endpoint, env) {
  const url = new URL(endpoint);
  // Accept either the raw private scalar (d) or the generator's {"d":"..."} JSON.
  const privateValue = env.VAPID_PRIVATE_KEY || env.VAPID_PRIVATE_JWK;
  if (!privateValue || !env.VAPID_PUBLIC_KEY) throw new Error('VAPID keys are not configured');
  let d = privateValue;
  try {
    const parsed = JSON.parse(privateValue);
    if (parsed && typeof parsed.d === 'string') d = parsed.d;
  } catch (_) {}
  const publicBytes = unb64u(env.VAPID_PUBLIC_KEY);
  if (publicBytes.length !== 65 || publicBytes[0] !== 4) throw new Error('VAPID_PUBLIC_KEY must be an uncompressed P-256 public key');
  const x = b64u(publicBytes.slice(1, 33));
  const y = b64u(publicBytes.slice(33, 65));
  const key = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', d, x, y, ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const now = Math.floor(Date.now() / 1000);
  const head = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const body = b64u(enc.encode(JSON.stringify({ aud: url.origin, exp: now + 12 * 60 * 60, sub: env.VAPID_SUBJECT || 'mailto:admin@example.com' })));
  const input = `${head}.${body}`;
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(input));
  return `${input}.${b64u(sig)}`;
}
async function sendOne(row, payload, env) {
  const token = await vapidToken(row.endpoint, env);
  const body = await encryptPush(row, payload);
  const response = await fetch(row.endpoint, { method: 'POST', headers: {
    'authorization': `vapid t=${token}, k=${env.VAPID_PUBLIC_KEY}`,
    'content-encoding': 'aes128gcm', 'content-type': 'application/octet-stream', 'ttl': '86400'
  }, body });
  return response.status;
}
async function supabaseUser(request, env) {
  const auth = request.headers.get('authorization') || '';
  if (!auth.startsWith('Bearer ')) return null;
  const r = await fetch(`${env.SUPABASE_URL}/auth/v1/user`, { headers: { apikey: env.SUPABASE_ANON_KEY, authorization: auth } });
  if (!r.ok) return null;
  return await r.json();
}
async function db(path, env, options = {}) {
  return fetch(`${env.SUPABASE_URL}/rest/v1/${path}`, { ...options, headers: {
    apikey: env.SUPABASE_SERVICE_ROLE_KEY, authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
    'content-type': 'application/json', ...(options.headers || {})
  }});
}


async function digestHex(value) {
  const bytes = await crypto.subtle.digest('SHA-256', enc.encode(value));
  return [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, '0')).join('');
}
async function deliverNotification(userId, type, category, title, body, dedupeKey, env) {
  const inserted = await db('valhalla_notifications?on_conflict=dedupe_key', env, {
    method: 'POST',
    headers: { Prefer: 'resolution=ignore-duplicates,return=representation' },
    body: JSON.stringify({ user_id: userId, type, title, body, url: '/', dedupe_key: dedupeKey })
  });
  if (!inserted.ok) throw new Error('Could not create in-app notification: ' + await inserted.text());
  const created = await inserted.json().catch(() => []);
  if (!Array.isArray(created) || !created.length) return { created: false, attempted: 0 };
  const response = await db(`push_subscriptions?user_id=eq.${encodeURIComponent(userId)}&select=id,endpoint,p256dh,auth,preferences`, env);
  if (!response.ok) throw new Error('Could not load push subscriptions');
  const rows = await response.json();
  const eligible = rows.filter(row => row.preferences?.[category] !== false);
  const outcomes = await Promise.all(eligible.map(async row => {
    try {
      const status = await sendOne({ endpoint: row.endpoint, keys: { p256dh: row.p256dh, auth: row.auth } }, {
        title, body, url: '/', tag: `valhalla-${dedupeKey.slice(0, 32)}`, category
      }, env);
      if (status === 404 || status === 410) await db(`push_subscriptions?id=eq.${encodeURIComponent(row.id)}`, env, { method: 'DELETE' });
      return { status };
    } catch (error) { return { error: String(error) }; }
  }));
  return { created: true, attempted: eligible.length, outcomes };
}
async function handleDatabaseWebhook(payload, env) {
  const table = payload?.table;
  const event = String(payload?.type || '').toUpperCase();
  const row = payload?.record || {};
  const old = payload?.old_record || {};
  const tasks = [];
  if (table === 'valhalla_friendships' && event === 'INSERT' && row.status === 'pending' && row.addressee_id) {
    const key = await digestHex(`friend-request:${row.id}`);
    tasks.push(deliverNotification(row.addressee_id, 'friend_request', 'friends', 'Новая заявка в друзья', 'Один из воинов хочет добавить тебя в друзья.', key, env));
  }
  if (table === 'valhalla_friendships' && event === 'UPDATE' && old.status !== 'accepted' && row.status === 'accepted' && row.requester_id) {
    const key = await digestHex(`friend-accepted:${row.id}`);
    tasks.push(deliverNotification(row.requester_id, 'friend_accepted', 'friends', 'Заявка принята', 'Твою заявку в друзья приняли.', key, env));
  }
  if (table === 'valhalla_clan_invites' && event === 'INSERT' && row.status === 'pending' && row.invited_user_id) {
    const key = await digestHex(`clan-invite:${row.id}`);
    tasks.push(deliverNotification(row.invited_user_id, 'clan_invite', 'clan', 'Приглашение в клан', 'Тебя пригласили вступить в клан VALHALLA.', key, env));
  }
  if (table === 'valhalla_clan_invites' && event === 'UPDATE' && old.status !== 'accepted' && row.status === 'accepted' && row.invited_by) {
    const key = await digestHex(`clan-invite-accepted:${row.id}`);
    tasks.push(deliverNotification(row.invited_by, 'clan_invite_accepted', 'clan', 'Приглашение принято', 'Воин принял приглашение в твой клан.', key, env));
  }
  if (table === 'valhalla_profiles' && event === 'UPDATE' && row.id && old.rank_title && row.rank_title && old.rank_title !== row.rank_title) {
    const key = await digestHex(`rank:${row.id}:${old.rank_title}:${row.rank_title}:${row.updated_at || ''}`);
    tasks.push(deliverNotification(row.id, 'rank_up', 'rank', 'Новое звание: ' + String(row.rank_title).slice(0, 80), 'Твой ранг в VALHALLA повышен.', key, env));
  }
  if (table === 'valhalla_data' && event === 'UPDATE' && row.user_id) {
    const before = Array.isArray(old.data?.achievements) ? old.data.achievements : [];
    const after = Array.isArray(row.data?.achievements) ? row.data.achievements : [];
    for (const item of after) {
      const serialized = JSON.stringify(item);
      if (before.some(existing => JSON.stringify(existing) === serialized)) continue;
      const label = String(item?.title || item?.name || item?.label || 'Новое достижение').slice(0, 100);
      const detail = String(item?.description || item?.metric || item?.category || 'Новое достижение добавлено в твою летопись.').slice(0, 240);
      const key = await digestHex(`achievement:${row.user_id}:${serialized}`);
      tasks.push(deliverNotification(row.user_id, 'achievement', 'achievements', 'Новое достижение: ' + label, detail, key, env));
    }
  }
  const results = await Promise.all(tasks);
  return { ok: true, processed: results.length, results };
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get('origin');
    const allowed = env.APP_ORIGIN;
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(origin) });
    if (allowed && origin && origin !== allowed) return json({ error: 'Origin not allowed' }, 403);
    const headers = cors(allowed || origin);
    const url = new URL(request.url);
    try {
      if (request.method === 'GET' && url.pathname === '/health') {
        const required = ['SUPABASE_URL', 'SUPABASE_ANON_KEY', 'SUPABASE_SERVICE_ROLE_KEY', 'VAPID_PRIVATE_KEY', 'VAPID_PUBLIC_KEY'];
        const missing = required.filter(name => !env[name]);
        return json({ ok: missing.length === 0, service: 'valhalla-push', missing }, missing.length ? 503 : 200, headers);
      }
      if (request.method === 'GET' && url.pathname === '/vapid-public-key') {
        if (!env.VAPID_PUBLIC_KEY) return json({ error: 'Push is not configured' }, 503, headers);
        return json({ publicKey: env.VAPID_PUBLIC_KEY }, 200, headers);
      }
      if (request.method === 'POST' && url.pathname === '/subscribe') {
        const user = await supabaseUser(request, env);
        if (!user?.id) return json({ error: 'Unauthorized' }, 401, headers);
        const sub = await request.json();
        if (!sub?.endpoint || !sub?.keys?.p256dh || !sub?.keys?.auth) return json({ error: 'Invalid subscription' }, 400, headers);
        const record = { user_id: user.id, endpoint: sub.endpoint, p256dh: sub.keys.p256dh, auth: sub.keys.auth, preferences: sub.preferences || {} };
        const saved = await db('push_subscriptions?on_conflict=endpoint', env, { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates,return=minimal' }, body: JSON.stringify(record) });
        if (!saved.ok) return json({ error: 'Could not save subscription', details: await saved.text() }, 502, headers);
        return json({ ok: true }, 200, headers);
      }
      if (request.method === 'POST' && url.pathname === '/unsubscribe') {
        const user = await supabaseUser(request, env);
        if (!user?.id) return json({ error: 'Unauthorized' }, 401, headers);
        const { endpoint } = await request.json();
        if (!endpoint) return json({ error: 'Missing endpoint' }, 400, headers);
        const deleted = await db(`push_subscriptions?user_id=eq.${encodeURIComponent(user.id)}&endpoint=eq.${encodeURIComponent(endpoint)}`, env, { method: 'DELETE' });
        if (!deleted.ok) return json({ error: 'Could not remove subscription' }, 502, headers);
        return json({ ok: true }, 200, headers);
      }
      if (request.method === 'POST' && url.pathname === '/database-webhook') {
        if (!env.SUPABASE_WEBHOOK_SECRET || request.headers.get('x-webhook-secret') !== env.SUPABASE_WEBHOOK_SECRET) return json({ error: 'Unauthorized' }, 401, headers);
        const payload = await request.json();
        if (!payload || payload.schema !== 'public' || !['valhalla_friendships', 'valhalla_clan_invites', 'valhalla_profiles', 'valhalla_data'].includes(payload.table)) return json({ error: 'Unsupported database event' }, 400, headers);
        const result = await handleDatabaseWebhook(payload, env);
        return json(result, 200, headers);
      }
      if (request.method === 'POST' && url.pathname === '/send') {
        if (!env.INTERNAL_API_KEY || request.headers.get('x-internal-key') !== env.INTERNAL_API_KEY) return json({ error: 'Unauthorized' }, 401, headers);
        const data = await request.json();
        if (!data.user_id || !data.title || !data.body) return json({ error: 'user_id, title and body are required' }, 400, headers);
        const q = `push_subscriptions?user_id=eq.${encodeURIComponent(data.user_id)}&select=id,endpoint,p256dh,auth,preferences`;
        const result = await db(q, env);
        if (!result.ok) return json({ error: 'Could not load subscriptions' }, 502, headers);
        const rows = await result.json();
        const category = data.category || 'general';
        const eligible = rows.filter(row => row.preferences?.[category] !== false);
        const payload = { title: data.title, body: data.body, url: data.url || '/', tag: data.tag || 'valhalla', category };
        const outcomes = await Promise.all(eligible.map(async row => {
          try {
            const status = await sendOne({ endpoint: row.endpoint, keys: { p256dh: row.p256dh, auth: row.auth } }, payload, env);
            if (status === 404 || status === 410) await db(`push_subscriptions?id=eq.${encodeURIComponent(row.id)}`, env, { method: 'DELETE' });
            return { status };
          } catch (e) { return { error: String(e) }; }
        }));
        return json({ ok: true, attempted: eligible.length, skipped: rows.length - eligible.length, outcomes }, 200, headers);
      }
      return json({ error: 'Not found' }, 404, headers);
    } catch (e) { return json({ error: 'Internal error', details: String(e) }, 500, headers); }
  },
  async scheduled(controller, env, ctx) {
    const result = await db('push_subscriptions?select=id,user_id,endpoint,p256dh,auth,preferences', env);
    if (!result.ok) throw new Error('Could not load push subscriptions for reminders');
    const rows = await result.json();
    const now = new Date();
    const scheduleCache = new Map();

    async function getSchedule(userId) {
      if (scheduleCache.has(userId)) return scheduleCache.get(userId);
      const q = `valhalla_data?user_id=eq.${encodeURIComponent(userId)}&select=data&limit=1`;
      const response = await db(q, env);
      if (!response.ok) throw new Error('Could not load user calendar');
      const records = await response.json();
      const schedule = Array.isArray(records?.[0]?.data?.schedule) ? records[0].data.schedule : [];
      scheduleCache.set(userId, schedule);
      return schedule;
    }

    function getLocalParts(date, timezone) {
      const parts = new Intl.DateTimeFormat('en-CA', {
        timeZone: timezone, year: 'numeric', month: '2-digit', day: '2-digit',
        hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
      }).formatToParts(date);
      return Object.fromEntries(parts.map(part => [part.type, part.value]));
    }

    for (const row of rows) {
      const pref = row.preferences || {};
      // Calendar reminders are controlled by the existing "training" preference.
      // Daily reminders remain a separate legacy preference (reminder=true).
      const calendarEnabled = pref.training !== false;
      const dailyEnabled = pref.reminder === true;
      if (!calendarEnabled && !dailyEnabled) continue;

      const timezone = typeof pref.timezone === 'string' && pref.timezone ? pref.timezone : 'UTC';
      let values;
      try { values = getLocalParts(now, timezone); } catch (_) { continue; }
      const localDate = `${values.year}-${values.month}-${values.day}`;
      const localHour = Number(values.hour);
      const localMinute = Number(values.minute);
      const currentLocalMinute = Date.UTC(Number(values.year), Number(values.month) - 1, Number(values.day), localHour, localMinute) / 60000;
      const reminderHour = Number.isInteger(Number(pref.reminderHour)) ? Number(pref.reminderHour) : 8;
      let nextPrefs = { ...pref };
      let changed = false;
      let subscriptionExpired = false;

      if (calendarEnabled) {
        try {
          const schedule = await getSchedule(row.user_id);
          const rawLead = Number(pref.calendarLeadMinutes);
          const lead = Number.isFinite(rawLead) ? Math.min(180, Math.max(5, rawLead)) : 30;
          const sentKeys = Array.isArray(pref.sentPlanReminders) ? [...pref.sentPlanReminders] : [];

          for (const plan of schedule) {
            if (!plan || plan.status !== 'planned' || !/^\d{4}-\d{2}-\d{2}$/.test(String(plan.date || '')) || !/^\d{2}:\d{2}$/.test(String(plan.time || ''))) continue;
            const [year, month, day] = plan.date.split('-').map(Number);
            const [hour, minute] = plan.time.split(':').map(Number);
            if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59) continue;

            // Schedule date/time are local wall-clock values in the user's timezone.
            const planLocalMinute = Date.UTC(year, month - 1, day, hour, minute) / 60000;
            const minutesUntil = planLocalMinute - currentLocalMinute;
            // The cron runs every 5 minutes; this catches the configured lead-time window once.
            if (minutesUntil > lead || minutesUntil <= lead - 5) continue;

            const reminderKey = `${plan.id || `${plan.date}-${plan.time}`}:${plan.date}:${plan.time}`;
            if (sentKeys.includes(reminderKey)) continue;
            const focus = String(plan.focus || plan.title || plan.kind || 'Тренировка').slice(0, 100);
            const payload = {
              title: 'Скоро тренировка',
              body: `Через ${lead} минут тренировка: ${focus}.`,
              url: '/?push=training',
              tag: `valhalla-plan-${String(plan.id || plan.date).slice(0, 80)}`,
              category: 'training'
            };
            const status = await sendOne({ endpoint: row.endpoint, keys: { p256dh: row.p256dh, auth: row.auth } }, payload, env);
            if (status === 404 || status === 410) {
              await db(`push_subscriptions?id=eq.${encodeURIComponent(row.id)}`, env, { method: 'DELETE' });
              subscriptionExpired = true;
              break;
            }
            if (status >= 200 && status < 300) {
              sentKeys.push(reminderKey);
              nextPrefs.sentPlanReminders = sentKeys.slice(-60);
              changed = true;
            }
          }
        } catch (_) { /* A calendar read or push failure must not stop other devices. */ }
      }
      if (subscriptionExpired) continue;

      if (dailyEnabled && localHour === reminderHour && pref.lastReminderDate !== localDate) {
        try {
          const payload = {
            title: 'Время для тренировки',
            body: 'Найди время для своей сегодняшней тренировки в VALHALLA.',
            url: '/?push=training', tag: `valhalla-training-${localDate}`, category: 'reminder'
          };
          const status = await sendOne({ endpoint: row.endpoint, keys: { p256dh: row.p256dh, auth: row.auth } }, payload, env);
          if (status === 404 || status === 410) {
            await db(`push_subscriptions?id=eq.${encodeURIComponent(row.id)}`, env, { method: 'DELETE' });
            continue;
          }
          if (status >= 200 && status < 300) { nextPrefs.lastReminderDate = localDate; changed = true; }
        } catch (_) { /* A failed device does not stop reminders for other users. */ }
      }

      if (changed) {
        await db(`push_subscriptions?id=eq.${encodeURIComponent(row.id)}`, env, {
          method: 'PATCH', headers: { Prefer: 'return=minimal' },
          body: JSON.stringify({ preferences: nextPrefs, updated_at: new Date().toISOString() })
        });
      }
    }
  }
};
