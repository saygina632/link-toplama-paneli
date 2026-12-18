const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 8080;
const PUBLIC = path.join(__dirname, "public");
const links = []; // in-memory; resets on restart

// WhatsApp is not connected: automatic collection is not active.
const status = { whatsappConnected: false, autoCollection: false };

function send(res, code, body, type = "application/json") {
  res.writeHead(code, { "Content-Type": type });
  res.end(typeof body === "string" ? body : JSON.stringify(body));
}

http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname === "/health") return send(res, 200, { ok: true });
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
