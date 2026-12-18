"use strict";
const http = require("http"), fs = require("fs"), path = require("path"), crypto = require("crypto");
const PORT = Number(process.env.PORT || 8080), PUBLIC = path.join(__dirname, "public");
const DATA_DIR = process.env.RAILWAY_VOLUME_MOUNT_PATH || "/data", DATA_FILE = path.join(DATA_DIR, "links.json");
const PASSWORD = process.env.PANEL_PASSWORD || "", SECRET = process.env.SESSION_SECRET || "";
const SESSION_MS = 7 * 24 * 60 * 60 * 1000, MAX_BODY = 32 * 1024;
let links = [], loginAttempts = new Map();
if (!PASSWORD || !SECRET || SECRET.length < 32) console.error("PANEL_PASSWORD ve güçlü SESSION_SECRET gerekli.");
function loadData(){ try { fs.mkdirSync(DATA_DIR,{recursive:true}); const d=JSON.parse(fs.readFileSync(DATA_FILE,"utf8")); links=Array.isArray(d.links)?d.links:[]; } catch(e){ if(e.code!=="ENOENT") console.error("Veri okunamadı:",e.message); } }
function saveData(){ fs.mkdirSync(DATA_DIR,{recursive:true}); const t=DATA_FILE+".tmp"; fs.writeFileSync(t,JSON.stringify({version:1,links},null,2),{mode:0o600}); fs.renameSync(t,DATA_FILE); }
function sign(v){ return crypto.createHmac("sha256",SECRET).update(v).digest("base64url"); }
function makeSession(){ const p=Buffer.from(JSON.stringify({exp:Date.now()+SESSION_MS,nonce:crypto.randomBytes(24).toString("base64url")})).toString("base64url"); return p+"."+sign(p); }
function validSession(req){
 if(!SECRET)return false;
 const jar={}; (req.headers.cookie||"").split(";").forEach(x=>{const i=x.indexOf("=");if(i>0)jar[x.slice(0,i).trim()]=x.slice(i+1).trim();});
 const parts=(jar.panel_session||"").split("."); if(parts.length!==2)return false;
 const a=Buffer.from(sign(parts[0])),b=Buffer.from(parts[1]); if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return false;
 try{return JSON.parse(Buffer.from(parts[0],"base64url").toString()).exp>Date.now();}catch{return false;}
}
function send(res,code,body,type="application/json; charset=utf-8",headers={}){res.writeHead(code,{"Content-Type":type,"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY","Content-Security-Policy":"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'",...headers});res.end(typeof body==="string"?body:JSON.stringify(body));}
function cookie(v,age){return "panel_session="+v+"; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age="+age;}
function readBody(req){return new Promise((resolve,reject)=>{let raw="";req.on("data",c=>{raw+=c;if(raw.length>MAX_BODY){reject(new Error("too_large"));req.destroy();}});req.on("end",()=>{try{resolve(JSON.parse(raw||"{}"));}catch{reject(new Error("invalid_json"));}});req.on("error",reject);});}
function sameOrigin(req){if(!req.headers.origin)return true;try{return new URL(req.headers.origin).host===req.headers.host;}catch{return false;}}
function cleanUrl(input){const u=new URL(String(input||""));if(!["http:","https:"].includes(u.protocol)||u.username||u.password)throw new Error("invalid_url");u.hash="";return u.href;}
function authRequired(req,res){if(validSession(req))return false;send(res,401,{error:"Oturum gerekli."});return true;}
loadData();
http.createServer(async(req,res)=>{
 const url=new URL(req.url,"http://localhost");
 if(req.method==="GET"&&url.pathname==="/health")return send(res,200,{ok:true});
 if(req.method==="POST"&&url.pathname==="/api/login"){
  if(!sameOrigin(req))return send(res,403,{error:"İstek kaynağı doğrulanamadı."});
  const ip=req.socket.remoteAddress||"unknown",s=loginAttempts.get(ip)||{count:0,until:0};
  if(s.until>Date.now())return send(res,429,{error:"Çok fazla deneme. Biraz bekleyin."});
  try{const body=await readBody(req),given=Buffer.from(String(body.password||"")),expected=Buffer.from(PASSWORD),ok=!!PASSWORD&&given.length===expected.length&&crypto.timingSafeEqual(given,expected);
   if(!ok){s.count++;if(s.count>=6){s.count=0;s.until=Date.now()+600000;}loginAttempts.set(ip,s);return send(res,401,{error:"Şifre hatalı."});}
   loginAttempts.delete(ip);return send(res,200,{ok:true},"application/json; charset=utf-8",{"Set-Cookie":cookie(makeSession(),SESSION_MS/1000)});
  }catch{return send(res,400,{error:"Geçersiz istek."});}
 }
 if(req.method==="POST"&&url.pathname==="/api/logout"){if(!sameOrigin(req))return send(res,403,{error:"İstek kaynağı doğrulanamadı."});return send(res,200,{ok:true},"application/json; charset=utf-8",{"Set-Cookie":cookie("",0)});}
 if(url.pathname.startsWith("/api/")){
  if(authRequired(req,res))return;
  if(req.method==="GET"&&url.pathname==="/api/status")return send(res,200,{whatsappConnected:false,autoCollection:false,mode:"manual",totalLinks:links.length});
  if(req.method==="GET"&&url.pathname==="/api/links")return send(res,200,links.slice().sort((a,b)=>b.addedAt.localeCompare(a.addedAt)));
  if(req.method==="POST"&&url.pathname==="/api/links"){
   if(!sameOrigin(req))return send(res,403,{error:"İstek kaynağı doğrulanamadı."});
   try{const b=await readBody(req),u=cleanUrl(b.url),old=links.find(x=>x.url===u);if(old)return send(res,200,{...old,duplicate:true});
    const item={id:crypto.randomUUID(),url:u,note:String(b.note||"").slice(0,300),sourceGroup:String(b.sourceGroup||"").slice(0,120),addedAt:new Date().toISOString()};links.push(item);saveData();return send(res,201,item);
   }catch(e){return send(res,e.message==="too_large"?413:400,{error:e.message==="invalid_url"?"Geçerli bir http/https bağlantısı girin.":"Geçersiz istek."});}
  }
  const del=url.pathname.match(/^\/api\/links\/([a-f0-9-]+)$/i);
  if(req.method==="DELETE"&&del){if(!sameOrigin(req))return send(res,403,{error:"İstek kaynağı doğrulanamadı."});const n=links.length;links=links.filter(x=>x.id!==del[1]);if(n!==links.length)saveData();return send(res,n===links.length?404:200,{ok:n!==links.length});}
  return send(res,404,{error:"Bulunamadı."});
 }
 if(req.method!=="GET"&&req.method!=="HEAD")return send(res,405,{error:"Method not allowed."});
 let pathname;try{pathname=decodeURIComponent(url.pathname);}catch{return send(res,400,"Bad request","text/plain");}
 const file=path.resolve(PUBLIC,pathname==="/ "||pathname==="/"? "index.html":pathname.replace(/^\/+/,""));
 if(!file.startsWith(PUBLIC+path.sep))return send(res,403,"Forbidden","text/plain");
 fs.readFile(file,(err,data)=>{if(err)return send(res,404,"Not found","text/plain");const ext=path.extname(file),types={".html":"text/html; charset=utf-8",".js":"text/javascript; charset=utf-8",".css":"text/css; charset=utf-8",".svg":"image/svg+xml",".png":"image/png",".ico":"image/x-icon"};res.writeHead(200,{"Content-Type":types[ext]||"application/octet-stream","Cache-Control":ext===".html"?"no-store":"public, max-age=3600","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY"});res.end(req.method==="HEAD"?undefined:data);});
}).listen(PORT,"0.0.0.0",()=>console.log("Link panel listening on "+PORT));
