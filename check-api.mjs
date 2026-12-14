process.env.AFAQ_LOCAL_DIR = "/tmp/afaq-local-data";
process.env.AFAQ_OWNER_PASSWORD = "afaq-owner-1";
const { default: handler } = await import("./netlify/functions/api.mjs");

const BASE = "https://dulcet-chaja-0c551c.netlify.app";
const origin = { origin: BASE };

async function call(path, options = {}) {
  return handler(new Request(BASE + path, options));
}

function cookieOf(res) {
  return (res.headers.get("set-cookie") || "").split(";")[0];
}

const results = [];
function check(name, ok, extra = "") {
  results.push((ok ? "PASS " : "FAIL ") + name + (extra ? " :: " + extra : ""));
}

let res = await call("/api/site");
let body = await res.json();
check("site 200", res.status === 200, String(res.status));
check("owner comes from env", body.ownerSet === true);

res = await call("/api/setup", {
  method: "POST",
  headers: { "content-type": "application/json", origin: "https://evil.example" },
  body: JSON.stringify({ password: "12345678" }),
});
check("foreign origin 403", res.status === 403, String(res.status));

res = await call("/api/setup", {
  method: "POST",
  headers: { "content-type": "application/json", ...origin },
  body: JSON.stringify({ password: "visitor-pass" }),
});
check("setup closed", [401, 403, 404].includes(res.status), String(res.status));

res = await call("/api/prices", {
  method: "POST",
  headers: { "content-type": "application/json", ...origin },
  body: JSON.stringify({ lang: "ar", key: "one", text: "من 150,000 دج" }),
});
check("write without login 401", res.status === 401, String(res.status));

res = await call("/api/login", {
  method: "POST",
  headers: { "content-type": "application/json", ...origin },
  body: JSON.stringify({ password: "afaq-owner-1" }),
});
const session = cookieOf(res);
check("owner login 200", res.status === 200, String(res.status));
check("login sets cookie", session.startsWith("afaq_owner="), session.slice(0, 20));
check("cookie is HttpOnly", (res.headers.get("set-cookie") || "").includes("HttpOnly"));

res = await call("/api/prices", {
  method: "POST",
  headers: { "content-type": "application/json", cookie: session, ...origin },
  body: JSON.stringify({ lang: "ar", key: "one", text: "من 150,000 دج" }),
});
check("price saved 200", res.status === 200, String(res.status));

const jpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xd9]);
res = await call("/api/photos", {
  method: "POST",
  headers: {
    "content-type": "image/jpeg",
    "x-caption": encodeURIComponent("صورة اختبار"),
    cookie: session,
    ...origin,
  },
  body: jpeg,
});
const photo = await res.json();
check("photo saved 200", res.status === 200 && photo.id === 1, JSON.stringify(photo));

res = await call("/api/site");
body = await res.json();
check("visitor sees price", body.prices.ar.one === "من 150,000 دج", JSON.stringify(body.prices));
check("visitor sees photo", body.photos.length === 1 && body.photos[0].src === photo.src, JSON.stringify(body.photos));
check("visitor is not owner", body.isOwner === false);

res = await call(photo.src);
check("media 200", res.status === 200, String(res.status));
check("media type", res.headers.get("content-type") === "image/jpeg", res.headers.get("content-type"));
const served = new Uint8Array(await res.arrayBuffer());
check("media bytes", served.length === jpeg.length, String(served.length));

res = await call("/api/logout", { method: "POST", headers: { cookie: session, ...origin } });
check("logout 200", res.status === 200, String(res.status));

res = await call("/api/prices", {
  method: "POST",
  headers: { "content-type": "application/json", cookie: "afaq_owner=999.deadbeef", ...origin },
  body: JSON.stringify({ lang: "ar", key: "two", text: "x" }),
});
check("bad cookie 401", res.status === 401, String(res.status));

res = await call("/api/login", {
  method: "POST",
  headers: { "content-type": "application/json", ...origin },
  body: JSON.stringify({ password: "afaq-owner-1" }),
});
check("login 200", res.status === 200, String(res.status));
const session2 = cookieOf(res);

res = await call("/api/prices", {
  method: "POST",
  headers: { "content-type": "application/json", cookie: session2, ...origin },
  body: JSON.stringify({ lang: "en", key: "two", text: "From DZD 500,000" }),
});
check("price after login 200", res.status === 200, String(res.status));

res = await call("/api/login", {
  method: "POST",
  headers: { "content-type": "application/json", ...origin },
  body: JSON.stringify({ password: "wrong-password" }),
});
check("wrong password 403", res.status === 403, String(res.status));

res = await call("/api/hide", {
  method: "POST",
  headers: { "content-type": "application/json", cookie: session2, ...origin },
  body: JSON.stringify({ src: "assets/photo-1.jpg" }),
});
check("hide 200", res.status === 200, String(res.status));

res = await call("/api/photos/1/caption", {
  method: "POST",
  headers: { "content-type": "application/json", cookie: session2, ...origin },
  body: JSON.stringify({ ar: "تعليق", en: "Caption" }),
});
check("caption 200", res.status === 200, String(res.status));

res = await call("/api/site");
body = await res.json();
check("hidden listed", body.hidden.includes("assets/photo-1.jpg"));
check("caption saved", body.photos[0].ar === "تعليق" && body.photos[0].en === "Caption", JSON.stringify(body.photos[0]));

res = await call("/api/photos/1", { method: "DELETE", headers: { cookie: session2, ...origin } });
check("photo delete 200", res.status === 200, String(res.status));

res = await call(photo.src);
check("deleted media 404", res.status === 404, String(res.status));

res = await call("/api/restore", {
  method: "POST",
  headers: { "content-type": "application/json", cookie: session2, ...origin },
  body: "{}",
});
check("restore 200", res.status === 200, String(res.status));

res = await call("/api/site");
body = await res.json();
check("owner still set", body.ownerSet === true);
check(
  "prices kept",
  body.prices.ar.one === "من 150,000 دج" && body.prices.en.two === "From DZD 500,000",
  JSON.stringify(body.prices)
);

res = await call("/api/photos", {
  method: "POST",
  headers: { "content-type": "image/svg+xml", cookie: session2, ...origin },
  body: "<svg/>",
});
check("svg upload 415", res.status === 415, String(res.status));

res = await call("/api/photos", {
  method: "POST",
  headers: { "content-type": "image/png", cookie: session2, ...origin },
  body: "not an image",
});
check("fake png 415", res.status === 415, String(res.status));

res = await call("/media/photos/x.jpg", { method: "POST", headers: origin, body: "x" });
check("media POST 405", res.status === 405, String(res.status));

res = await call("/api/hide", {
  method: "POST",
  headers: { "content-type": "application/json", cookie: session2, ...origin },
  body: JSON.stringify({ src: "../secret" }),
});
check("bad hide src 400", res.status === 400, String(res.status));

for (let i = 0; i < 6; i++) {
  res = await call("/api/login", {
    method: "POST",
    headers: { "content-type": "application/json", ...origin },
    body: JSON.stringify({ password: "nope-nope" }),
  });
}
check("login locked 429", res.status === 429, String(res.status));

res = await call("/api/login", {
  method: "POST",
  headers: { "content-type": "application/json", ...origin },
  body: JSON.stringify({ password: "afaq-owner-1" }),
});
check("lock blocks right password 429", res.status === 429, String(res.status));

console.log(results.join("\n"));
const failed = results.filter((line) => line.startsWith("FAIL"));
console.log(failed.length ? "\nFAILED: " + failed.length : "\nALL PASSED");
process.exit(failed.length ? 1 : 0);
