// Server for the Afaq site on Netlify.
//
// Visitors read prices and photos from Netlify Blobs, so the owner's changes
// show to everyone. Only the owner can write. The owner makes a password the
// first time, and later signs in with it. The password is stored as a scrypt
// hash, never as plain text.

import {
  createHmac,
  randomBytes,
  randomUUID,
  scryptSync,
  timingSafeEqual,
} from "node:crypto";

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
const HIDDEN_SRC = /^assets\/[A-Za-z0-9._-]+$/;
const COOKIE = "afaq_owner";
const SESSION_SECONDS = 30 * 24 * 60 * 60;

// AI text helper for the owner. It calls the RouterPlus gateway with one key.
// Docs: https://app.routerplus.com/docs/agent-integration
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

// ---------- storage ----------

let storePromise = null;

function getDataStore() {
  if (!storePromise) storePromise = makeStore();
  return storePromise;
}

async function makeStore() {
  // Local test mode: keep the data in a folder.
  const localDir = process.env.AFAQ_LOCAL_DIR;
  if (localDir) {
    const fs = await import("node:fs/promises");
    const path = await import("node:path");
    await fs.mkdir(localDir, { recursive: true });
    const fileOf = (key) => path.join(localDir, encodeURIComponent(key));
    return {
      async getJSON(key) {
        try {
          return JSON.parse(await fs.readFile(fileOf(key), "utf8"));
        } catch (e) {
          return null;
        }
      },
      async setJSON(key, value) {
        await fs.writeFile(fileOf(key), JSON.stringify(value));
      },
      async getBytes(key) {
        try {
          return new Uint8Array(await fs.readFile(fileOf(key)));
        } catch (e) {
          return null;
        }
      },
      async setBytes(key, bytes) {
        await fs.writeFile(fileOf(key), Buffer.from(bytes));
      },
      async remove(key) {
        try {
          await fs.unlink(fileOf(key));
        } catch (e) {
          /* already gone */
        }
      },
    };
  }

  const { getStore } = await import("@netlify/blobs");
  const store = getStore({ name: "afaq", consistency: "strong" });
  return {
    async getJSON(key) {
      const value = await store.get(key, { type: "json" });
      return value ?? null;
    },
    async setJSON(key, value) {
      await store.setJSON(key, value);
    },
    async getBytes(key) {
      const value = await store.get(key, { type: "arrayBuffer" });
      return value ? new Uint8Array(value) : null;
    },
    async setBytes(key, bytes) {
      await store.set(key, bytes);
    },
    async remove(key) {
      await store.delete(key);
    },
  };
}

async function readData(store) {
  const [prices, photos, hidden, owner] = await Promise.all([
    store.getJSON("prices"),
    store.getJSON("photos"),
    store.getJSON("hidden"),
    store.getJSON("owner"),
  ]);
  return {
    prices: { ar: (prices && prices.ar) || {}, en: (prices && prices.en) || {} },
    photos: Array.isArray(photos) ? photos : [],
    hidden: Array.isArray(hidden) ? hidden : [],
    owner: owner || null,
  };
}

// ---------- owner password ----------

function hashPassword(password, salt) {
  return scryptSync(password, salt, 32).toString("hex");
}

function makeOwner(password) {
  const salt = randomBytes(16).toString("hex");
  return { salt, hash: hashPassword(password, salt), created: Date.now() };
}

function passwordMatches(password, owner) {
  if (!owner) return false;
  const wanted = Buffer.from(owner.hash, "hex");
  const given = Buffer.from(hashPassword(password, owner.salt), "hex");
  return wanted.length === given.length && timingSafeEqual(wanted, given);
}

function signSession(owner, exp) {
  return createHmac("sha256", owner.hash)
    .update("afaq:" + exp)
    .digest("base64url");
}

function makeSession(owner) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  return exp + "." + signSession(owner, exp);
}

function sessionIsValid(token, owner) {
  if (!token || !owner) return false;
  const dot = token.indexOf(".");
  if (dot < 1) return false;
  const exp = Number(token.slice(0, dot));
  if (!Number.isFinite(exp) || exp * 1000 < Date.now()) return false;
  const given = Buffer.from(token.slice(dot + 1));
  const wanted = Buffer.from(signSession(owner, exp));
  return given.length === wanted.length && timingSafeEqual(given, wanted);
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
  return (
    COOKIE + "=" + value + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + maxAge
  );
}

function isOwnerRequest(request, owner) {
  return sessionIsValid(readCookie(request, COOKIE), owner);
}

// ---------- helpers ----------

function sameOrigin(request) {
  const origin = request.headers.get("origin");
  if (origin) {
    try {
      return new URL(origin).origin === new URL(request.url).origin;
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

// Read the real image type from the first bytes. This stops a file that only
// claims to be an image, such as a script with an image name.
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
function clientKey(request, context) {
  const ip =
    (context && typeof context.ip === "string" && context.ip) ||
    (request.headers.get("x-nf-client-connection-ip") || "").trim() ||
    ((request.headers.get("x-forwarded-for") || "").split(",")[0] || "").trim() ||
    "unknown";
  return ip.slice(0, 60).replace(/[^A-Za-z0-9.:_-]/g, "_");
}

async function lockLeft(store, id) {
  const row = await store.getJSON("throttle/" + id);
  if (!row || !row.until || row.until <= Date.now()) return 0;
  return Math.ceil((row.until - Date.now()) / 1000);
}

async function noteFailure(store, id) {
  const old = await store.getJSON("throttle/" + id);
  const fails = ((old && old.until && old.until <= Date.now() ? 0 : (old && old.fails) || 0) + 1);
  const until = fails >= MAX_FAILS ? Date.now() + LOCK_MS : 0;
  await store.setJSON("throttle/" + id, { fails, until });
}

async function clearFailures(store, id) {
  await store.remove("throttle/" + id);
}

// ---------- routes ----------

async function serveMedia(store, path, method) {
  if (method !== "GET" && method !== "HEAD") return new Response("Method not allowed", { status: 405 });
  const key = path.slice("/media/".length);
  if (!MEDIA_KEY.test(key)) return new Response("Not found", { status: 404 });
  const bytes = await store.getBytes(key);
  if (!bytes) return new Response("Not found", { status: 404 });
  return new Response(bytes, {
    headers: {
      "content-type": typeFromKey(key),
      "cache-control": "public, max-age=31536000, immutable",
      "x-content-type-options": "nosniff",
    },
  });
}

async function siteState(request, store, data) {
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
    isOwner: isOwnerRequest(request, data.owner),
    signedIn: isOwnerRequest(request, data.owner),
  });
}

async function ownerLogin(request, store, data, context) {
  if (!data.owner) return json({ error: "noOwner" }, 409);
  const id = clientKey(request, context);
  const wait = await lockLeft(store, id);
  if (wait) return json({ error: "tooMany" }, 429, { "retry-after": String(wait) });

  const body = await readJson(request);
  const password = body && typeof body.password === "string" ? body.password : "";
  if (!password || password.length > MAX_PASSWORD) return json({ error: "password" }, 400);
  if (!passwordMatches(password, data.owner)) {
    await noteFailure(store, id);
    return json({ error: "wrongPassword" }, 403);
  }
  await clearFailures(store, id);
  return json({ ok: true }, 200, { "set-cookie": sessionCookie(makeSession(data.owner), SESSION_SECONDS) });
}

// The owner password comes from the site environment (AFAQ_OWNER_PASSWORD).
// No visitor can claim the site, because there is no endpoint that makes an
// owner on request.
async function ensureOwner(store, data) {
  if (data.owner) return;
  const password = process.env.AFAQ_OWNER_PASSWORD || "";
  if (password.length < MIN_PASSWORD || password.length > MAX_PASSWORD) return;
  const owner = makeOwner(password);
  await store.setJSON("owner", owner);
  data.owner = owner;
}

async function aiDraft(prompt, model) {
  const key = process.env.ROUTERPLUS_API_KEY || "";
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
  let data = null;
  try {
    data = await res.json();
  } catch (e) {
    data = null;
  }

  if (!res.ok) {
    const err = (data && data.error) || {};
    const kind =
      (err.metadata && err.metadata.error_type) ||
      res.headers.get("x-tm-error-code") ||
      err.type ||
      "error";
    // No retry on insufficient_quota: the owner must add credit first.
    if (kind === "insufficient_quota") {
      return json({ error: "insufficientQuota", billingUrl: ROUTERPLUS_BILLING_URL }, 402);
    }
    if (kind === "rate_limit") return json({ error: "rateLimit", requestId }, 429);
    return json({ error: "aiFailed", kind, requestId }, 502);
  }

  const message = data && data.choices && data.choices[0] && data.choices[0].message;
  const text = message && typeof message.content === "string" ? message.content.trim() : "";
  const cost = data && data.usage && typeof data.usage.cost === "number" ? data.usage.cost : null;
  console.log("routerplus ai", JSON.stringify({ model, requestId, cost }));
  return json({ ok: true, model, text, cost, requestId });
}

async function ownerWrites(request, store, path, data) {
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
    await store.setJSON("prices", prices);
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
    const key = "photos/" + randomUUID() + "." + extFromType(type);
    await store.setBytes(key, bytes);
    const photos = [...data.photos];
    const id = (photos.reduce((max, row) => Math.max(max, Number(row.id) || 0), 0) || 0) + 1;
    photos.push({ id, key, ar: caption, en: caption, created: Date.now() });
    await store.setJSON("photos", photos);
    return json({ ok: true, id, src: "/media/" + key, ar: caption, en: caption });
  }

  if (path.startsWith("/api/photos/") && request.method === "DELETE") {
    const id = Number(path.slice("/api/photos/".length));
    const row = data.photos.find((item) => item.id === id);
    if (!row) return json({ error: "missing" }, 404);
    await store.remove(row.key);
    await store.setJSON(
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
    await store.setJSON("photos", photos);
    return json({ ok: true, ar, en });
  }

  if (path === "/api/hide") {
    const body = await readJson(request);
    const src = body && typeof body.src === "string" ? body.src.slice(0, 200) : "";
    if (!src || !HIDDEN_SRC.test(src) || src.includes("..")) return json({ error: "src" }, 400);
    if (!data.hidden.includes(src)) {
      if (data.hidden.length >= MAX_HIDDEN) return json({ error: "full" }, 400);
      await store.setJSON("hidden", [...data.hidden, src]);
    }
    return json({ ok: true });
  }

  if (path === "/api/restore") {
    await store.setJSON("hidden", []);
    return json({ ok: true });
  }

  if (path === "/api/ai") {
    const body = await readJson(request);
    if (!body) return json({ error: "body" }, 400);
    const prompt = typeof body.prompt === "string" ? body.prompt.trim().slice(0, MAX_AI_PROMPT) : "";
    if (!prompt) return json({ error: "prompt" }, 400);
    const model = typeof body.model === "string" && body.model ? body.model : DEFAULT_AI_MODEL;
    if (!AI_MODELS.has(model)) return json({ error: "model" }, 400);
    return aiDraft(prompt, model);
  }

  return json({ error: "notFound" }, 404);
}

export default async function handler(request, context = {}) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path.startsWith("/media/")) {
    return serveMedia(await getDataStore(), path, request.method);
  }

  if (!path.startsWith("/api/")) return new Response("Not found", { status: 404 });

  try {
    if (request.method !== "GET" && !sameOrigin(request)) {
      return json({ error: "forbidden" }, 403);
    }
    const store = await getDataStore();
    const data = await readData(store);
    await ensureOwner(store, data);

    if (path === "/api/site") return siteState(request, store, data);
    if (path === "/api/login" && request.method === "POST") return ownerLogin(request, store, data, context);
    if (path === "/api/logout" && request.method === "POST") {
      return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
    }

    if (request.method !== "GET") {
      if (!isOwnerRequest(request, data.owner)) {
        return json({ error: data.owner ? "password" : "noOwner" }, 401);
      }
      return ownerWrites(request, store, path, data);
    }
  } catch (e) {
    console.error("afaq api error", e);
    return json({ error: "server", debug: String((e && e.stack) || e) }, 500);
  }

  return json({ error: "notFound" }, 404);
}

export const config = { path: ["/api/*", "/media/*"] };
