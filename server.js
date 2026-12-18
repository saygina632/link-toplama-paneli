const http = require("http");
const fs = require("fs");
const path = require("path");

const crypto = require("crypto");
const net = require("net");

const PANEL_PASSWORD = process.env.PANEL_PASSWORD;
if (!PANEL_PASSWORD) {
  console.error("PANEL_PASSWORD ayarlı değil; uygulama herkese açık çalıştırılmayacak. Çıkılıyor.");
  process.exit(1);
}
const SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET ayarlı değil veya 32 karakterden kısa; uygulama başlatılmıyor. Çıkılıyor.");
  process.exit(1);
}
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const COOKIE = "panel_session";
const sha = (v) => crypto.createHash("sha256").update(String(v)).digest();
const SESSION_KEY = crypto.createHash("sha256").update(SESSION_SECRET).digest();
const sign = (p) => crypto.createHmac("sha256", SESSION_KEY).update(p).digest("base64url");

function makeSession() {
  const p = `${Date.now() + SESSION_TTL_MS}.${crypto.randomBytes(16).toString("base64url")}`;
  return `${p}.${sign(p)}`;
}
function validSession(tok) {
  if (!tok) return false;
  const i = tok.lastIndexOf(".");
  if (i < 0) return false;
  const p = tok.slice(0, i), mac = tok.slice(i + 1);
  const a = Buffer.from(mac), b = Buffer.from(sign(p));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  return Number(p.split(".")[0]) > Date.now();
}
function getCookie(req, name) {
  for (const part of (req.headers.cookie || "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}
const cookieAttrs = "; Path=/; HttpOnly; Secure; SameSite=Strict";

// Rate limit failed logins: 5 per 15 min per client IP, plus a global cap.
const WINDOW_MS = 15 * 60 * 1000, MAX_FAILS = 5, GLOBAL_MAX = 1000;
const fails = new Map();
let globalFails = [];
// Behind Railway's edge proxy the client IP is in X-Real-IP, which the edge sets itself
// (a client-sent value is overwritten). Outside Railway, headers are untrusted and the
// socket address is used. TRUST_PROXY=true/false overrides the detection.
const TRUST_PROXY = process.env.TRUST_PROXY
  ? process.env.TRUST_PROXY === "true"
  : Boolean(process.env.RAILWAY_ENVIRONMENT_ID || process.env.RAILWAY_PUBLIC_DOMAIN);
function normalizeIp(raw) {
  let ip = String(raw || "").trim().replace(/^::ffff:/i, "");
  if (net.isIPv6(ip)) {
    // A single user controls a whole /64; key on it so rotating addresses can't bypass the limit.
    const groups = ip.includes("::")
      ? (() => { const [h, t] = ip.split("::"); const hh = h ? h.split(":") : [], tt = t ? t.split(":") : [];
          return [...hh, ...Array(8 - hh.length - tt.length).fill("0"), ...tt]; })()
      : ip.split(":");
    return groups.slice(0, 4).map((g) => g.toLowerCase().replace(/^0+(?=.)/, "")).join(":") + "::/64";
  }
  return net.isIPv4(ip) ? ip : "";
}
function clientIp(req) {
  if (TRUST_PROXY) {
    const real = normalizeIp(req.headers["x-real-ip"]);
    if (real) return real;
  }
  return normalizeIp(req.socket.remoteAddress) || "unknown";
}
function recent(arr) { const t = Date.now() - WINDOW_MS; return arr.filter((x) => x > t); }
function limited(ip) {
  globalFails = recent(globalFails);
  const l = recent(fails.get(ip) || []);
  l.length ? fails.set(ip, l) : fails.delete(ip);
  return l.length >= MAX_FAILS || globalFails.length >= GLOBAL_MAX;
}
function recordFail(ip) {
  if (fails.size > 10000 && !fails.has(ip)) fails.delete(fails.keys().next().value);
  fails.set(ip, [...recent(fails.get(ip) || []), Date.now()]);
  globalFails.push(Date.now());
}
setInterval(() => { for (const ip of [...fails.keys()]) limited(ip); }, 60000).unref();

const LOGIN_HTML = `<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Giriş - Link Toplama Paneli</title>
<style>body{font-family:system-ui;max-width:360px;margin:4rem auto;padding:0 1rem}input{padding:.5rem;width:100%;box-sizing:border-box;margin:.25rem 0}button{padding:.5rem 1rem}.err{color:#b00020}</style></head>
<body><h1>Giriş</h1><form id="f"><input id="p" type="password" placeholder="Parola" autocomplete="current-password" required autofocus><button>Giriş yap</button></form>
<p class="err" id="e"></p>
<script>
document.getElementById('f').onsubmit=async e=>{e.preventDefault();
  const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:document.getElementById('p').value})});
  if(r.ok){location.href='/'}
  else document.getElementById('e').textContent=r.status===429?'Çok fazla başarısız deneme. Daha sonra tekrar deneyin.':'Parola hatalı.'};
</script></body></html>`;

function readBody(req, cb) {
  let data = "";
  req.on("data", (c) => { data += c; if (data.length > 1e5) req.destroy(); });
  req.on("end", () => cb(data));
}

const PORT = process.env.PORT || 8080;
const PUBLIC = path.join(__dirname, "public");
const links = []; // in-memory; resets on restart

// WhatsApp is not connected: automatic collection is not active.
const status = { whatsappConnected: false, autoCollection: false };

function send(res, code, body, type = "application/json", extra = {}) {
  res.writeHead(code, { "Content-Type": type, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extra });
  res.end(typeof body === "string" ? body : JSON.stringify(body));
}

http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname === "/health") return send(res, 200, { ok: true });

  if (url.pathname === "/login" && req.method === "GET") {
    if (validSession(getCookie(req, COOKIE))) { res.writeHead(302, { Location: "/" }); return res.end(); }
    return send(res, 200, LOGIN_HTML, "text/html; charset=utf-8");
  }
  if (url.pathname === "/login" && req.method === "POST") {
    const ip = clientIp(req);
    if (limited(ip)) return send(res, 429, { error: "Çok fazla deneme" }, "application/json", { "Retry-After": "900" });
    return readBody(req, (data) => {
      let pw = "";
      try { pw = String(JSON.parse(data).password ?? ""); } catch {}
      if (crypto.timingSafeEqual(sha(pw), sha(PANEL_PASSWORD))) {
        fails.delete(ip);
        return send(res, 200, { ok: true }, "application/json", {
          "Set-Cookie": `${COOKIE}=${makeSession()}${cookieAttrs}; Max-Age=${SESSION_TTL_MS / 1000}`,
        });
      }
      recordFail(ip);
      send(res, 401, { error: "Parola hatalı" });
    });
  }
  if (url.pathname === "/logout" && req.method === "POST") {
    return send(res, 200, { ok: true }, "application/json", { "Set-Cookie": `${COOKIE}=${cookieAttrs}; Max-Age=0` });
  }
  if (!validSession(getCookie(req, COOKIE))) {
    if (req.method === "GET" && !url.pathname.startsWith("/api/")) { res.writeHead(302, { Location: "/login", "Cache-Control": "no-store" }); return res.end(); }
    return send(res, 401, { error: "Giriş gerekli" });
  }
  if (url.pathname === "/api/status") return send(res, 200, status);
  if (url.pathname === "/api/links" && req.method === "GET") return send(res, 200, links);
  if (url.pathname === "/api/links" && req.method === "POST") {
    let data = "";
    req.on("data", (c) => { data += c; if (data.length > 1e5) req.destroy(); });
    req.on("end", () => {
      try {
        const { url: u, note } = JSON.parse(data);
        const parsed = new URL(u);
        if (!/^https?:$/.test(parsed.protocol)) throw new Error("bad protocol");
        const item = { id: links.length + 1, url: parsed.href, note: String(note || ""), addedAt: new Date().toISOString() };
        links.push(item);
        send(res, 201, item);
      } catch { send(res, 400, { error: "Geçersiz URL" }); }
    });
    return;
  }
  if (req.method !== "GET") return send(res, 405, { error: "method not allowed" });
  const file = path.join(PUBLIC, url.pathname === "/" ? "index.html" : url.pathname);
  if (!file.startsWith(PUBLIC)) return send(res, 403, { error: "forbidden" });
  fs.readFile(file, (err, buf) => {
    if (err) return send(res, 404, { error: "not found" });
    const type = file.endsWith(".html") ? "text/html; charset=utf-8" : "application/octet-stream";
    res.writeHead(200, { "Content-Type": type });
    res.end(buf);
  });
}).listen(PORT, "0.0.0.0", () => console.log(`listening on ${PORT}`));
