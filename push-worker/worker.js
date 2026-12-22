
const enc = new TextEncoder();

const b64u = (bytes) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");

const unb64u = (s) =>
  Uint8Array.from(
    atob(s.replace(/-/g, "+").replace(/_/g, "/") +
      "=".repeat((4 - s.length % 4) % 4)),
    c => c.charCodeAt(0)
  );

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...headers
    }
  });

const cors = (origin) => ({
  "access-control-allow-origin": origin || "null",
  "access-control-allow-methods": "GET,POST,OPTIONS",
  "access-control-allow-headers":
    "authorization,content-type,x-internal-key,x-setup-token",
  "vary": "Origin"
});

async function hmac(keyBytes, data) {
  const key = await crypto.subtle.importKey(
    "raw", keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false, ["sign"]
  );
  return new Uint8Array(
    await crypto.subtle.sign("HMAC", key, data)
  );
}

async function hkdfExpand(prk, info, length) {
  let previous = new Uint8Array(0);
  let output = new Uint8Array(0);
  let counter = 1;

  while (output.length < length) {
    const input = new Uint8Array(
      previous.length + info.length + 1
    );
    input.set(previous);
    input.set(info, previous.length);
    input[input.length - 1] = counter++;

    previous = await hmac(prk, input);

    const next = new Uint8Array(
      output.length + previous.length
    );
    next.set(output);
    next.set(previous, output.length);
    output = next;
  }

  return output.slice(0, length);
}

async function encryptPush(subscription, payload) {
  const clientPublic = unb64u(subscription.keys.p256dh);
  const authSecret = unb64u(subscription.keys.auth);

  if (clientPublic.length !== 65 || authSecret.length !== 16) {
    throw new Error("Invalid subscription key lengths");
  }

  const serverKeys = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );

  const serverPublic = new Uint8Array(
    await crypto.subtle.exportKey("raw", serverKeys.publicKey)
  );

  const clientKey = await crypto.subtle.importKey(
    "raw",
    clientPublic,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );

  const shared = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: clientKey },
      serverKeys.privateKey,
      256
    )
  );

  const info = enc.encode("WebPush: info\0");
  const context = new Uint8Array(
    info.length + clientPublic.length + serverPublic.length
  );

  context.set(info);
  context.set(clientPublic, info.length);
  context.set(serverPublic, info.length + clientPublic.length);

  const prk = await hmac(authSecret, shared);
  const ikm = await hkdfExpand(prk, context, 32);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk2 = await hmac(salt, ikm);

  const cek = await hkdfExpand(
    prk2,
    enc.encode("Content-Encoding: aes128gcm\0"),
    16
  );

  const nonce = await hkdfExpand(
    prk2,
    enc.encode("Content-Encoding: nonce\0"),
    12
  );

  const plain = enc.encode(JSON.stringify(payload));
  const record = new Uint8Array(plain.length + 1);

  record.set(plain);
  record[plain.length] = 2;

  const aesKey = await crypto.subtle.importKey(
    "raw", cek, "AES-GCM", false, ["encrypt"]
  );

  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, tagLength: 128 },
      aesKey,
      record
    )
  );

  const header = new Uint8Array(
    16 + 4 + 1 + serverPublic.length
  );

  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, 4096, false);
  header[20] = serverPublic.length;
  header.set(serverPublic, 21);

  const body = new Uint8Array(
    header.length + ciphertext.length
  );

  body.set(header);
  body.set(ciphertext, header.length);

  return body;
}

async function vapidToken(endpoint, env) {
  const url = new URL(endpoint);

  const privateValue =
    env.VAPID_PRIVATE_KEY || env.VAPID_PRIVATE_JWK;

  if (!privateValue || !env.VAPID_PUBLIC_KEY) {
    throw new Error("VAPID keys are not configured");
  }

  let d = privateValue;

  try {
    const parsed = JSON.parse(privateValue);
    if (parsed && typeof parsed.d === "string") {
      d = parsed.d;
    }
  } catch (_) {}

  const publicBytes = unb64u(env.VAPID_PUBLIC_KEY);

  if (publicBytes.length !== 65 || publicBytes[0] !== 4) {
    throw new Error(
      "VAPID_PUBLIC_KEY must be an uncompressed P-256 public key"
    );
  }

  const x = b64u(publicBytes.slice(1, 33));
  const y = b64u(publicBytes.slice(33, 65));

  const key = await crypto.subtle.importKey(
    "jwk",
    {
      kty: "EC",
      crv: "P-256",
      d,
      x,
      y,
      ext: true
    },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );

  const now = Math.floor(Date.now() / 1000);

  const head = b64u(
    enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" }))
  );

  const body = b64u(
    enc.encode(JSON.stringify({
      aud: url.origin,
      exp: now + 12 * 60 * 60,
      sub: env.VAPID_SUBJECT || "mailto:admin@example.com"
    }))
  );

  const input = `${head}.${body}`;

  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    enc.encode(input)
  );

  return `${input}.${b64u(sig)}`;
}

async function sendOne(row, payload, env) {
  const token = await vapidToken(row.endpoint, env);

  const body = await encryptPush(row, payload);

  const response = await fetch(row.endpoint, {
    method: "POST",
    headers: {
      "authorization":
        `vapid t=${token}, k=${env.VAPID_PUBLIC_KEY}`,
      "content-encoding": "aes128gcm",
      "content-type": "application/octet-stream",
      "ttl": "86400"
    },
    body
  });

  return response.status;
}

async function supabaseUser(request, env) {
  const auth = request.headers.get("authorization") || "";

  if (!auth.startsWith("Bearer ")) return null;

  const r = await fetch(
    `${env.SUPABASE_URL}/auth/v1/user`,
    {
      headers: {
        apikey: env.SUPABASE_ANON_KEY,
        authorization: auth
      }
    }
  );

  if (!r.ok) return null;

  return await r.json();
}

async function db(path, env, options = {}) {
  return fetch(
    `${env.SUPABASE_URL}/rest/v1/${path}`,
    {
      ...options,
      headers: {
        apikey: env.SUPABASE_SERVICE_ROLE_KEY,
        authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        "content-type": "application/json",
        ...(options.headers || {})
      }
    }
  );
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("origin");
    const allowed = env.APP_ORIGIN;

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: cors(origin)
      });
    }

    if (allowed && origin && origin !== allowed) {
      return json({ error: "Origin not allowed" }, 403);
    }

    const headers = cors(allowed || origin);
    const url = new URL(request.url);

    try {
      if (
        request.method === "GET" &&
        url.pathname === "/health"
      ) {
        const required = [
          "SUPABASE_URL",
          "SUPABASE_ANON_KEY",
          "SUPABASE_SERVICE_ROLE_KEY",
          "VAPID_PRIVATE_KEY",
          "VAPID_PUBLIC_KEY"
        ];

        const missing = required.filter(name => !env[name]);

        return json(
          {
            ok: missing.length === 0,
            service: "valhalla-push",
            missing
          },
          missing.length ? 503 : 200,
          headers
        );
      }

      if (
        request.method === "GET" &&
        url.pathname === "/vapid-public-key"
      ) {
        if (!env.VAPID_PUBLIC_KEY) {
          return json(
            { error: "Push is not configured" },
            503,
            headers
          );
        }

        return json(
          { publicKey: env.VAPID_PUBLIC_KEY },
          200,
          headers
        );
      }

      if (
        request.method === "POST" &&
        url.pathname === "/subscribe"
      ) {
        const user = await supabaseUser(request, env);

        if (!user?.id) {
          return json({ error: "Unauthorized" }, 401, headers);
        }

        const sub = await request.json();

        if (
          !sub?.endpoint ||
          !sub?.keys?.p256dh ||
          !sub?.keys?.auth
        ) {
          return json(
            { error: "Invalid subscription" },
            400,
            headers
          );
        }

        const record = {
          user_id: user.id,
          endpoint: sub.endpoint,
          p256dh: sub.keys.p256dh,
          auth: sub.keys.auth,
          preferences: sub.preferences || {}
        };

        const saved = await db(
          "push_subscriptions?on_conflict=endpoint",
          env,
          {
            method: "POST",
            headers: {
              Prefer: "resolution=merge-duplicates,return=minimal"
            },
            body: JSON.stringify(record)
          }
        );

        if (!saved.ok) {
          return json(
            { error: "Could not save subscription" },
            502,
            headers
          );
        }

        return json({ ok: true }, 200, headers);
      }

      if (
        request.method === "POST" &&
        url.pathname === "/unsubscribe"
      ) {
        const user = await supabaseUser(request, env);

        if (!user?.id) {
          return json({ error: "Unauthorized" }, 401, headers);
        }

        const { endpoint } = await request.json();

        if (!endpoint) {
          return json(
            { error: "Missing endpoint" },
            400,
            headers
          );
        }

        const deleted = await db(
          `push_subscriptions?user_id=eq.${encodeURIComponent(user.id)}&endpoint=eq.${encodeURIComponent(endpoint)}`,
          env,
          { method: "DELETE" }
        );

        if (!deleted.ok) {
          return json(
            { error: "Could not remove subscription" },
            502,
            headers
          );
        }

        return json({ ok: true }, 200, headers);
      }

      if (
        request.method === "POST" &&
        url.pathname === "/send"
      ) {
        const internalKey =
          env.INTERNAL_API_KEY || env.Generator_Token;

        if (
          !internalKey ||
          request.headers.get("x-internal-key") !== internalKey
        ) {
          return json({ error: "Unauthorized" }, 401, headers);
        }

        const data = await request.json();

        if (!data.user_id || !data.title || !data.body) {
          return json(
            { error: "user_id, title and body are required" },
            400,
            headers
          );
        }

        const q =
          `push_subscriptions?user_id=eq.${encodeURIComponent(data.user_id)}&select=id,endpoint,p256dh,auth,preferences`;

        const result = await db(q, env);

        if (!result.ok) {
          return json(
            { error: "Could not load subscriptions" },
            502,
            headers
          );
        }

        const rows = await result.json();

        const payload = {
          title: data.title,
          body: data.body,
          url: data.url || "/",
          tag: data.tag || "valhalla",
          category: data.category || "general"
        };

        const outcomes = await Promise.all(
          rows.map(async row => {
            try {
              const status = await sendOne(
                {
                  endpoint: row.endpoint,
                  keys: {
                    p256dh: row.p256dh,
                    auth: row.auth
                  }
                },
                payload,
                env
              );

              if (status === 404 || status === 410) {
                await db(
                  `push_subscriptions?id=eq.${encodeURIComponent(row.id)}`,
                  env,
                  { method: "DELETE" }
                );
              }

              return { status };
            } catch (e) {
              return { error: String(e) };
            }
          })
        );

        return json(
          {
            ok: true,
            attempted: rows.length,
            outcomes
          },
          200,
          headers
        );
      }

      return json({ error: "Not found" }, 404, headers);

    } catch (e) {
      return json(
        {
          error: "Internal error",
          details: String(e)
        },
        500,
        headers
      );
    }
  }
};

