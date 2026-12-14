// Server for the Afaq site.
//
// Visitors read prices and photos from D1 and R2, so the owner's changes show
// to everyone. Only the owner can write: they sign in with Freebuff and enter
// the owner code once. The owner is then kept in D1.

import { createFreebuffAuth, isSameOriginRequest } from "@freebuff/auth";

const SERVICE_KEYS = new Set(["one", "two", "three", "four"]);
const LANGS = new Set(["ar", "en"]);
const MAX_PHOTO_BYTES = 6 * 1024 * 1024;
const MAX_CAPTION = 80;
const MAX_PRICE = 60;

// sha256 of the owner code. The code itself is not in this file.
const OWNER_CODE_HASH = "2865fa3f458e28e97dc0ea726a91e3f9f847ea51eace59f48370c15271e86740";

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
};

let auth;
let schemaReady = false;

function getAuth(env) {
  if (!auth) {
    auth = createFreebuffAuth({
      clientId: env.FREEBUFF_CLIENT_ID,
      issuer: env.FREEBUFF_ISSUER,
      baseUrl: env.APP_ORIGIN,
    });
  }
  return auth;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });
}

async function ensureSchema(env) {
  if (schemaReady) return;
  const statements = [
    "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS prices (lang TEXT NOT NULL, skey TEXT NOT NULL, text TEXT NOT NULL, PRIMARY KEY (lang, skey))",
    "CREATE TABLE IF NOT EXISTS photos (id INTEGER PRIMARY KEY AUTOINCREMENT, r2key TEXT NOT NULL, ar TEXT NOT NULL DEFAULT '', en TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS hidden (src TEXT PRIMARY KEY)",
  ];
  for (const sql of statements) {
    await env.DB.prepare(sql).run();
  }
  schemaReady = true;
}

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function getOwnerSub(env) {
  const row = await env.DB.prepare("SELECT v FROM meta WHERE k = 'owner'").first();
  return row ? row.v : null;
}

async function readJson(request) {
  try {
    return await request.json();
  } catch (e) {
    return null;
  }
}

function cleanText(value, max) {
  if (typeof value !== "string") return "";
  return value.replace(/\s+/g, " ").trim().slice(0, max);
}

function photoKey(ext) {
  const id = crypto.randomUUID();
  return "photos/" + id + (ext ? "." + ext : "");
}

function extFromType(type) {
  if (type === "image/png") return "png";
  if (type === "image/webp") return "webp";
  if (type === "image/gif") return "gif";
  return "jpg";
}

export default {
  async fetch(request, env) {
    const authInstance = getAuth(env);
    return authInstance.wrap(async (req) => {
      const url = new URL(req.url);
      const path = url.pathname;

      // ---- media from R2 ----
      if (path.startsWith("/media/")) {
        const key = path.slice("/media/".length);
        if (!key || !key.startsWith("photos/")) return new Response("Not found", { status: 404 });
        const object = await env.FILES.get(key);
        if (!object) return new Response("Not found", { status: 404 });
        const headers = new Headers();
        object.writeHttpMetadata(headers);
        if (!headers.get("content-type")) headers.set("content-type", "image/jpeg");
        headers.set("cache-control", "public, max-age=31536000, immutable");
        headers.set("etag", object.httpEtag);
        return new Response(object.body, { headers });
      }

      if (path === "/api/site") {
        await ensureSchema(env);
        const user = await authInstance.getUser(req);
        const owner = await getOwnerSub(env);

        const priceRows = await env.DB.prepare("SELECT lang, skey, text FROM prices").all();
        const prices = { ar: {}, en: {} };
        for (const row of priceRows.results || []) {
          if (!prices[row.lang]) prices[row.lang] = {};
          prices[row.lang][row.skey] = row.text;
        }

        const photoRows = await env.DB.prepare(
          "SELECT id, r2key, ar, en FROM photos ORDER BY id ASC"
        ).all();
        const photos = (photoRows.results || []).map((row) => ({
          id: row.id,
          src: "/media/" + row.r2key,
          ar: row.ar,
          en: row.en,
        }));

        const hiddenRows = await env.DB.prepare("SELECT src FROM hidden").all();
        const hidden = (hiddenRows.results || []).map((row) => row.src);

        return json({
          prices,
          photos,
          hidden,
          signedIn: Boolean(user),
          isOwner: Boolean(user && owner && user.sub === owner),
          ownerSet: Boolean(owner),
        });
      }

      // ---- owner-only writes ----
      if (path.startsWith("/api/") && req.method !== "GET") {
        if (!isSameOriginRequest(req, env.APP_ORIGIN)) {
          return json({ error: "forbidden" }, 403);
        }
        const user = await authInstance.getUser(req);
        if (!user) return json({ error: "signin" }, 401);
        await ensureSchema(env);

        if (path === "/api/claim") {
          const body = await readJson(req);
          const code = body && typeof body.code === "string" ? body.code.trim() : "";
          const hash = await sha256Hex(code);
          if (hash !== OWNER_CODE_HASH) return json({ error: "code" }, 403);
          const owner = await getOwnerSub(env);
          if (owner && owner !== user.sub) return json({ error: "taken" }, 403);
          await env.DB.prepare(
            "INSERT INTO meta (k, v) VALUES ('owner', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v"
          )
            .bind(user.sub)
            .run();
          return json({ ok: true, isOwner: true });
        }

        const owner = await getOwnerSub(env);
        if (!owner || owner !== user.sub) return json({ error: "notOwner" }, 403);

        if (path === "/api/prices") {
          const body = await readJson(req);
          if (!body) return json({ error: "body" }, 400);
          const lang = String(body.lang || "");
          const skey = String(body.key || "");
          if (!LANGS.has(lang) || !SERVICE_KEYS.has(skey)) return json({ error: "input" }, 400);
          const text = cleanText(body.text, MAX_PRICE);
          if (text) {
            await env.DB.prepare(
              "INSERT INTO prices (lang, skey, text) VALUES (?, ?, ?) ON CONFLICT(lang, skey) DO UPDATE SET text = excluded.text"
            )
              .bind(lang, skey, text)
              .run();
          } else {
            await env.DB.prepare("DELETE FROM prices WHERE lang = ? AND skey = ?")
              .bind(lang, skey)
              .run();
          }
          return json({ ok: true, text });
        }

        if (path === "/api/photos" && req.method === "POST") {
          const type = req.headers.get("content-type") || "image/jpeg";
          if (!type.startsWith("image/")) return json({ error: "type" }, 415);
          const buffer = await req.arrayBuffer();
          if (!buffer.byteLength || buffer.byteLength > MAX_PHOTO_BYTES) {
            return json({ error: "size" }, 413);
          }
          let rawCaption = req.headers.get("x-caption") || "";
          try {
            rawCaption = decodeURIComponent(rawCaption);
          } catch (e) {
            rawCaption = "";
          }
          const caption = cleanText(rawCaption, MAX_CAPTION);
          const key = photoKey(extFromType(type));
          await env.FILES.put(key, buffer, { httpMetadata: { contentType: type } });
          const row = await env.DB.prepare(
            "INSERT INTO photos (r2key, ar, en, created_at) VALUES (?, ?, ?, ?) RETURNING id"
          )
            .bind(key, caption, caption, Date.now())
            .first();
          return json({ ok: true, id: row ? row.id : null, src: "/media/" + key, ar: caption, en: caption });
        }

        if (path.startsWith("/api/photos/") && req.method === "DELETE") {
          const id = Number(path.slice("/api/photos/".length));
          if (!Number.isInteger(id)) return json({ error: "id" }, 400);
          const row = await env.DB.prepare("SELECT r2key FROM photos WHERE id = ?").bind(id).first();
          if (!row) return json({ error: "missing" }, 404);
          await env.FILES.delete(row.r2key);
          await env.DB.prepare("DELETE FROM photos WHERE id = ?").bind(id).run();
          return json({ ok: true });
        }

        if (path.startsWith("/api/photos/") && path.endsWith("/caption") && req.method === "POST") {
          const id = Number(path.slice("/api/photos/".length, -"/caption".length));
          if (!Number.isInteger(id)) return json({ error: "id" }, 400);
          const body = await readJson(req);
          if (!body) return json({ error: "body" }, 400);
          const ar = cleanText(body.ar, MAX_CAPTION);
          const en = cleanText(body.en, MAX_CAPTION);
          await env.DB.prepare("UPDATE photos SET ar = ?, en = ? WHERE id = ?")
            .bind(ar, en, id)
            .run();
          return json({ ok: true, ar, en });
        }

        if (path === "/api/hide") {
          const body = await readJson(req);
          const src = body && typeof body.src === "string" ? body.src.slice(0, 300) : "";
          if (!src) return json({ error: "src" }, 400);
          await env.DB.prepare("INSERT INTO hidden (src) VALUES (?) ON CONFLICT(src) DO NOTHING")
            .bind(src)
            .run();
          return json({ ok: true });
        }

        if (path === "/api/restore") {
          if (req.method !== "POST") return json({ error: "method" }, 405);
          await env.DB.prepare("DELETE FROM hidden").run();
          return json({ ok: true });
        }
      }

      return env.ASSETS.fetch(req);
    })(request, env);
  },
};
