// Server for the Afaq site on Cloudflare Workers (Freebuff Sites).
//
// Visitors read prices and photos from D1 and R2, so the owner's changes
// show to everyone. Only the owner can write. The owner signs in with the
// password from the AFAQ_OWNER_PASSWORD secret, at /owner only. The password
// is stored as a PBKDF2 hash, never as plain text.

const SERVICE_KEYS = new Set(["one", "two", "three", "four"]);
const LANGS = new Set(["ar", "en"]);
const MAX_PHOTO_BYTES = 4 * 1024 * 1024;
const MAX_CAPTION = 80;
const MAX_PRICE = 60;
const MIN_PASSWORD = 8;
const MAX_PASSWORD = 200;
const MAX_PHOTOS = 60;
const MAX_HIDDEN = 200;
const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;
const IMAGE_TYPES = new Set(["image/jpeg", "image/png", "image/webp", "image/gif"]);
const MEDIA_KEY = /^photos\/[A-Za-z0-9-]+\.(jpg|png|webp|gif)$/;
const HIDDEN_SRC = /^assets\/[A-Za-z0-9._/-]+$/;
const COOKIE = "afaq_owner";
const SESSION_SECONDS = 30 * 24 * 60 * 60;
const PBKDF2_ITER = 100000;

// AI text helper for the owner. It calls the RouterPlus gateway with one key.
const ROUTERPLUS_API_URL = "https://api.routerplus.com/v1";
const ROUTERPLUS_BILLING_URL = "https://app.routerplus.com/console/billing";
const DEFAULT_AI_MODEL = "gpt-4o-mini";
const AI_MODELS = new Set(["gpt-4o-mini", "gpt-4o", "claude-haiku-4-5", "claude-sonnet-5"]);
const AI_MAX_TOKENS = 400;
const MAX_AI_PROMPT = 1000;

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
};

function json(data, status = 200, extraHeaders) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...JSON_HEADERS, ...(extraHeaders || {}) },
  });
}

// ---------- encoding helpers ----------

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(text) {
  const pad = text.length % 4 ? "=".repeat(4 - (text.length % 4)) : "";
  const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function fromHex(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ---------- storage (D1 key-value table) ----------

let schemaReady = null;

function ensureSchema(env) {
  if (!schemaReady) {
    schemaReady = (async () => {
      await env.DB.prepare(
        "CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)"
      ).run();
    })().catch((e) => {
      schemaReady = null;
      throw e;
    });
  }
  return schemaReady;
}

async function getJSON(env, key) {
  const row = await env.DB.prepare("SELECT v FROM kv WHERE k = ?").bind(key).first();
  if (!row) return null;
  try {
    return JSON.parse(row.v);
  } catch (e) {
    return null;
  }
}

async function setJSON(env, key, value) {
  await env.DB.prepare(
    "INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v"
  )
    .bind(key, JSON.stringify(value))
    .run();
}

async function removeKey(env, key) {
  await env.DB.prepare("DELETE FROM kv WHERE k = ?").bind(key).run();
}

async function readData(env) {
  const [prices, photos, hidden, owner] = await Promise.all([
    getJSON(env, "prices"),
    getJSON(env, "photos"),
    getJSON(env, "hidden"),
    getJSON(env, "owner"),
  ]);
  return {
    prices: { ar: (prices && prices.ar) || {}, en: (prices && prices.en) || {} },
    photos: Array.isArray(photos) ? photos : [],
    hidden: Array.isArray(hidden) ? hidden : [],
    owner: owner || null,
  };
}

// ---------- owner password ----------

async function hashPassword(password, saltHex) {
  const salt = fromHex(saltHex);
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITER },
    key,
    256
  );
  return toHex(new Uint8Array(bits));
}

async function makeOwner(password) {
  const saltBytes = crypto.getRandomValues(new Uint8Array(16));
  const salt = toHex(saltBytes);
  return { salt, hash: await hashPassword(password, salt), created: Date.now() };
}

async function passwordMatches(password, owner) {
  if (!owner || !owner.salt || !owner.hash) return false;
  const given = fromHex(await hashPassword(password, owner.salt));
  return safeEqual(fromHex(owner.hash), given);
}

async function sessionKey(owner) {
  return crypto.subtle.importKey(
    "raw",
    fromHex(owner.hash),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function signSession(owner, exp) {
  const key = await sessionKey(owner);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode("afaq:" + exp));
  return toBase64Url(new Uint8Array(sig));
}

async function makeSession(owner) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  return exp + "." + (await signSession(owner, exp));
}

async function sessionIsValid(token, owner) {
  if (!token || !owner) return false;
  const dot = token.indexOf(".");
  if (dot < 1) return false;
  const exp = Number(token.slice(0, dot));
  if (!Number.isFinite(exp) || exp * 1000 < Date.now()) return false;
  const key = await sessionKey(owner);
  const sig = fromBase64Url(token.slice(dot + 1));
  if (sig.length !== 32) return false;
  return crypto.subtle.verify("HMAC", key, sig, encoder.encode("afaq:" + exp));
}

function readCookie(request, name) {
  const raw = request.headers.get("cookie") || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    if (part.slice(0, i).trim() !== name) continue;
    try {
      return decodeURIComponent(part.slice(i + 1).trim());
    } catch (e) {
      return "";
    }
  }
  return "";
}

function sessionCookie(value, maxAge) {
  return COOKIE + "=" + value + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + maxAge;
}

async function isOwnerRequest(request, owner) {
  return sessionIsValid(readCookie(request, COOKIE), owner);
}

// ---------- helpers ----------

function sameOrigin(request, env) {
  const origin = request.headers.get("origin");
  if (origin) {
    try {
      const clean = new URL(origin).origin;
      if (clean === new URL(request.url).origin) return true;
      // Local dev tunnel only: set AFAQ_DEV_ORIGIN in wrangler.toml, never in production.
      return Boolean(env && env.AFAQ_DEV_ORIGIN && clean === env.AFAQ_DEV_ORIGIN);
    } catch (e) {
      return false;
    }
  }
  const site = request.headers.get("sec-fetch-site");
  return site === "same-origin" || site === "none";
}

function cleanText(value, max) {
  if (typeof value !== "string") return "";
  return value.replace(/\s+/g, " ").trim().slice(0, max);
}

async function readJson(request) {
  try {
    return await request.json();
  } catch (e) {
    return null;
  }
}

function typeFromKey(key) {
  if (key.endsWith(".png")) return "image/png";
  if (key.endsWith(".webp")) return "image/webp";
  if (key.endsWith(".gif")) return "image/gif";
  return "image/jpeg";
}

function extFromType(type) {
  if (type === "image/png") return "png";
  if (type === "image/webp") return "webp";
  if (type === "image/gif") return "gif";
  return "jpg";
}

// Read the real image type from the first bytes.
function typeFromBytes(bytes) {
  if (!bytes || bytes.length < 4) return "";
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "image/jpeg";
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return "image/png";
  if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46) return "image/gif";
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
    bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50
  ) {
    return "image/webp";
  }
  return "";
}

// Only a few tries for the password. After that the caller waits.
function clientKey(request) {
  const ip = (request.headers.get("cf-connecting-ip") || "").trim() ||
    ((request.headers.get("x-forwarded-for") || "").split(",")[0] || "").trim() ||
    "unknown";
  return ip.slice(0, 60).replace(/[^A-Za-z0-9.:_-]/g, "_");
}

async function lockLeft(env, id) {
  const row = await getJSON(env, "throttle/" + id);
  if (!row || !row.until || row.until <= Date.now()) return 0;
  return Math.ceil((row.until - Date.now()) / 1000);
}

async function noteFailure(env, id) {
  const old = await getJSON(env, "throttle/" + id);
  const fails = (old && old.until && old.until <= Date.now() ? 0 : (old && old.fails) || 0) + 1;
  const until = fails >= MAX_FAILS ? Date.now() + LOCK_MS : 0;
  await setJSON(env, "throttle/" + id, { fails, until });
}

// The owner password comes from the site secret (AFAQ_OWNER_PASSWORD).
// No visitor can claim the site: there is no endpoint that makes an owner.
async function ensureOwner(env, data) {
  if (data.owner) return;
  const password = env.AFAQ_OWNER_PASSWORD || "";
  if (password.length < MIN_PASSWORD || password.length > MAX_PASSWORD) return;
  const owner = await makeOwner(password);
  await setJSON(env, "owner", owner);
  data.owner = owner;
}

// ---------- routes ----------

async function serveMedia(env, path, method) {
  if (method !== "GET" && method !== "HEAD") return new Response("Method not allowed", { status: 405 });
  const key = path.slice("/media/".length);
  if (!MEDIA_KEY.test(key)) return new Response("Not found", { status: 404 });
  const object = await env.FILES.get(key);
  if (!object) return new Response("Not found", { status: 404 });
  const headers = new Headers();
  headers.set("content-type", typeFromKey(key));
  headers.set("cache-control", "public, max-age=31536000, immutable");
  headers.set("x-content-type-options", "nosniff");
  headers.set("etag", object.httpEtag);
  return new Response(method === "HEAD" ? null : object.body, { headers });
}

async function siteState(request, env, data) {
  const owner = await isOwnerRequest(request, data.owner);
  return json({
    prices: data.prices,
    photos: data.photos.map((row) => ({
      id: row.id,
      src: "/media/" + row.key,
      ar: row.ar || "",
      en: row.en || "",
    })),
    hidden: data.hidden,
    ownerSet: Boolean(data.owner),
    isOwner: owner,
    signedIn: owner,
  });
}

async function ownerLogin(request, env, data) {
  if (!data.owner) return json({ error: "noOwner" }, 409);
  const id = clientKey(request);
  const wait = await lockLeft(env, id);
  if (wait) return json({ error: "tooMany" }, 429, { "retry-after": String(wait) });

  const body = await readJson(request);
  const password = body && typeof body.password === "string" ? body.password : "";
  if (!password || password.length > MAX_PASSWORD) return json({ error: "password" }, 400);
  if (!(await passwordMatches(password, data.owner))) {
    await noteFailure(env, id);
    return json({ error: "wrongPassword" }, 403);
  }
  await removeKey(env, "throttle/" + id);
  return json({ ok: true }, 200, {
    "set-cookie": sessionCookie(await makeSession(data.owner), SESSION_SECONDS),
  });
}

async function aiDraft(env, prompt, model) {
  const key = env.ROUTERPLUS_API_KEY || "";
  if (!key) return json({ error: "noAiKey" }, 503);

  let res;
  try {
    res = await fetch(ROUTERPLUS_API_URL + "/chat/completions", {
      method: "POST",
      headers: {
        authorization: "Bearer " + key,
        "content-type": "application/json",
        "X-Title": "Afaq Site",
      },
      body: JSON.stringify({
        model,
        max_tokens: AI_MAX_TOKENS,
        messages: [
          {
            role: "system",
            content:
              "You write short text for the Afaq business website. Answer with the text only, in the language of the request.",
          },
          { role: "user", content: prompt },
        ],
      }),
    });
  } catch (e) {
    return json({ error: "aiNetwork" }, 502);
  }

  const requestId = res.headers.get("x-request-id");
  let body = null;
  try {
    body = await res.json();
  } catch (e) {
    body = null;
  }

  if (!res.ok) {
    const err = (body && body.error) || {};
    const kind =
      (err.metadata && err.metadata.error_type) ||
      res.headers.get("x-tm-error-code") ||
      err.type ||
      "error";
    if (kind === "insufficient_quota") {
      return json({ error: "insufficientQuota", billingUrl: ROUTERPLUS_BILLING_URL }, 402);
    }
    if (kind === "rate_limit") return json({ error: "rateLimit", requestId }, 429);
    return json({ error: "aiFailed", kind, requestId }, 502);
  }

  const message = body && body.choices && body.choices[0] && body.choices[0].message;
  const text = message && typeof message.content === "string" ? message.content.trim() : "";
  const cost = body && body.usage && typeof body.usage.cost === "number" ? body.usage.cost : null;
  console.log("routerplus ai", JSON.stringify({ model, requestId, cost }));
  return json({ ok: true, model, text, cost, requestId });
}

async function ownerWrites(request, env, path, data) {
  const owner = data.owner;
  if (!owner) return json({ error: "noOwner" }, 409);

  if (path === "/api/prices") {
    const body = await readJson(request);
    if (!body) return json({ error: "body" }, 400);
    const lang = String(body.lang || "");
    const skey = String(body.key || "");
    if (!LANGS.has(lang) || !SERVICE_KEYS.has(skey)) return json({ error: "input" }, 400);
    const text = cleanText(body.text, MAX_PRICE);
    const prices = { ar: { ...data.prices.ar }, en: { ...data.prices.en } };
    if (text) prices[lang][skey] = text;
    else delete prices[lang][skey];
    await setJSON(env, "prices", prices);
    return json({ ok: true, text });
  }

  if (path === "/api/photos" && request.method === "POST") {
    if (data.photos.length >= MAX_PHOTOS) return json({ error: "full" }, 400);
    const claimed = (request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
    if (!IMAGE_TYPES.has(claimed)) return json({ error: "type" }, 415);
    const buffer = await request.arrayBuffer();
    if (!buffer.byteLength || buffer.byteLength > MAX_PHOTO_BYTES) {
      return json({ error: "size" }, 413);
    }
    const bytes = new Uint8Array(buffer);
    const type = typeFromBytes(bytes);
    if (!type || !IMAGE_TYPES.has(type)) return json({ error: "type" }, 415);
    let caption = request.headers.get("x-caption") || "";
    try {
      caption = decodeURIComponent(caption);
    } catch (e) {
      caption = "";
    }
    caption = cleanText(caption, MAX_CAPTION);
    const key = "photos/" + crypto.randomUUID() + "." + extFromType(type);
    await env.FILES.put(key, bytes, { httpMetadata: { contentType: type } });
    const photos = [...data.photos];
    const id = (photos.reduce((max, row) => Math.max(max, Number(row.id) || 0), 0) || 0) + 1;
    photos.push({ id, key, ar: caption, en: caption, created: Date.now() });
    await setJSON(env, "photos", photos);
    return json({ ok: true, id, src: "/media/" + key, ar: caption, en: caption });
  }

  if (path.startsWith("/api/photos/") && request.method === "DELETE") {
    const id = Number(path.slice("/api/photos/".length));
    const row = data.photos.find((item) => item.id === id);
    if (!row) return json({ error: "missing" }, 404);
    await env.FILES.delete(row.key);
    await setJSON(
      env,
      "photos",
      data.photos.filter((item) => item.id !== id)
    );
    return json({ ok: true });
  }

  if (path.startsWith("/api/photos/") && path.endsWith("/caption") && request.method === "POST") {
    const id = Number(path.slice("/api/photos/".length, -"/caption".length));
    const body = await readJson(request);
    if (!body) return json({ error: "body" }, 400);
    const ar = cleanText(body.ar, MAX_CAPTION);
    const en = cleanText(body.en, MAX_CAPTION);
    let found = false;
    const photos = data.photos.map((row) => {
      if (row.id !== id) return row;
      found = true;
      return { ...row, ar, en };
    });
    if (!found) return json({ error: "missing" }, 404);
    await setJSON(env, "photos", photos);
    return json({ ok: true, ar, en });
  }

  if (path === "/api/hide") {
    const body = await readJson(request);
    const src = body && typeof body.src === "string" ? body.src.slice(0, 200) : "";
    if (!src || !HIDDEN_SRC.test(src) || src.includes("..")) return json({ error: "src" }, 400);
    if (!data.hidden.includes(src)) {
      if (data.hidden.length >= MAX_HIDDEN) return json({ error: "full" }, 400);
      await setJSON(env, "hidden", [...data.hidden, src]);
    }
    return json({ ok: true });
  }

  if (path === "/api/restore") {
    await setJSON(env, "hidden", []);
    return json({ ok: true });
  }

  if (path === "/api/ai") {
    const body = await readJson(request);
    if (!body) return json({ error: "body" }, 400);
    const prompt = typeof body.prompt === "string" ? body.prompt.trim().slice(0, MAX_AI_PROMPT) : "";
    if (!prompt) return json({ error: "prompt" }, 400);
    const model = typeof body.model === "string" && body.model ? body.model : DEFAULT_AI_MODEL;
    if (!AI_MODELS.has(model)) return json({ error: "model" }, 400);
    return aiDraft(env, prompt, model);
  }

  return json({ error: "notFound" }, 404);
}

async function handleApi(request, env, path) {
  try {
    if (request.method !== "GET" && !sameOrigin(request, env)) {
      return json({ error: "forbidden" }, 403);
    }
    await ensureSchema(env);
    const data = await readData(env);
    await ensureOwner(env, data);

    if (path === "/api/site") return siteState(request, env, data);
    if (path === "/api/login" && request.method === "POST") return ownerLogin(request, env, data);
    if (path === "/api/logout" && request.method === "POST") {
      return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
    }

    if (request.method !== "GET") {
      if (!(await isOwnerRequest(request, data.owner))) {
        return json({ error: data.owner ? "password" : "noOwner" }, 401);
      }
      return ownerWrites(request, env, path, data);
    }
  } catch (e) {
    console.error("afaq api error", e);
    return json({ error: "server" }, 500);
  }

  return json({ error: "notFound" }, 404);
}

function withPageHeaders(response) {
  const headers = new Headers(response.headers);
  headers.set("x-content-type-options", "nosniff");
  headers.set("x-frame-options", "DENY");
  headers.set("referrer-policy", "strict-origin-when-cross-origin");
  headers.set("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=()");
  headers.set("strict-transport-security", "max-age=31536000");
  headers.set("cache-control", "no-cache");
  headers.set(
    "content-security-policy",
    "default-src 'self'; script-src 'self' https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self' https://cloudflareinsights.com; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
  );
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path.startsWith("/media/")) return serveMedia(env, path, request.method);
    if (path.startsWith("/api/")) return handleApi(request, env, path);

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method not allowed", { status: 405 });
    }

    // The owner link opens the same page; the page script turns on edit mode
    // only at this path.
    if (/^\/owner\/?$/i.test(path)) {
      const indexUrl = new URL("/index.html", url);
      const response = await env.ASSETS.fetch(new Request(indexUrl, { method: request.method }));
      return withPageHeaders(response);
    }

    const response = await env.ASSETS.fetch(request);
    return withPageHeaders(response);
  },
};
