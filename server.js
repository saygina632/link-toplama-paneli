"use strict";
const http=require("http"),fs=require("fs"),path=require("path"),crypto=require("crypto");
const PORT=Number(process.env.PORT||8080),PUBLIC=path.join(__dirname,"public");
const DATA_DIR=process.env.RAILWAY_VOLUME_MOUNT_PATH||"/data",DATA_FILE=path.join(DATA_DIR,"links.json"),CFG_FILE=path.join(DATA_DIR,"panel-config.json"),STATUS_FILE=path.join(DATA_DIR,"link-status.json"),GROUPS_FILE=path.join(DATA_DIR,"groups-cache.json"),AUTH_DIR=path.join(DATA_DIR,"whatsapp-auth"),AUTH_DB=path.join(DATA_DIR,"whatsapp-auth.sqlite");
const PASSWORD=process.env.PANEL_PASSWORD||"",SECRET=process.env.SESSION_SECRET||"",SESSION_MS=7*864e5,MAX_BODY=32768;
let links=[],selectedGroups=[],activeLinkIds=new Set(),inviteValidationRunning=false,inviteValidationBlockedUntil=0,wa={state:"disconnected",qr:null,error:null,groups:[],socket:null,starting:false,retry:null,saveCreds:null};
const mkdir=()=>fs.mkdirSync(DATA_DIR,{recursive:true});
function readJson(file,fallback){try{return JSON.parse(fs.readFileSync(file,"utf8"))}catch{return fallback}}
function atomic(file,data){mkdir();const tmp=file+".tmp";fs.writeFileSync(tmp,JSON.stringify(data,null,2),{mode:0o600});fs.renameSync(tmp,file)}
function load(){mkdir();const d=readJson(DATA_FILE,{links:[]});links=Array.isArray(d.links)?d.links:[];const st=readJson(STATUS_FILE,{active:[]});activeLinkIds=new Set(Array.isArray(st.active)?st.active.filter(id=>links.some(x=>x.id===id)):[]);const c=readJson(CFG_FILE,{selectedGroups:[]});selectedGroups=Array.isArray(c.selectedGroups)?c.selectedGroups:[];const cached=readJson(GROUPS_FILE,[]);if(Array.isArray(cached))wa.groups=cached.filter(g=>g&&typeof g.id==="string").map(g=>({...g,name:usableGroupName(g.name)||"Grup adı alınamadı"}));const known=new Map(wa.groups.map(g=>[g.id,g]));for(const item of links){if(item.sourceJid&&usableGroupName(item.sourceGroup)){const old=known.get(item.sourceJid);if(!old||!usableGroupName(old.name))known.set(item.sourceJid,{id:item.sourceJid,name:item.sourceGroup,participants:old?.participants||0})}}wa.groups=[...known.values()];selectedGroups=selectedGroups.filter(id=>wa.groups.some(g=>g.id===id));if(selectedGroups.length===0&&wa.groups.length){selectedGroups=wa.groups.map(g=>g.id);console.log("No saved group selection; enabling collection for all cached groups:",selectedGroups.length)}saveConfig()}
function saveLinks(){atomic(DATA_FILE,{version:2,links})}function saveConfig(){atomic(CFG_FILE,{selectedGroups})}function saveActiveStatus(){atomic(STATUS_FILE,{version:1,active:[...activeLinkIds]})}
function sign(v){return crypto.createHmac("sha256",SECRET).update(v).digest("base64url")}
function session(){const p=Buffer.from(JSON.stringify({exp:Date.now()+SESSION_MS,n:crypto.randomBytes(24).toString("base64url")})).toString("base64url");return p+"."+sign(p)}
function valid(req){if(!SECRET)return false;const c={};(req.headers.cookie||"").split(";").forEach(x=>{const i=x.indexOf("=");if(i>0)c[x.slice(0,i).trim()]=x.slice(i+1).trim()});const p=(c.panel_session||"").split(".");if(p.length!==2)return false;const a=Buffer.from(sign(p[0])),b=Buffer.from(p[1]);if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return false;try{return JSON.parse(Buffer.from(p[0],"base64url")).exp>Date.now()}catch{return false}}
function send(res,code,data,type="application/json; charset=utf-8",headers={}){res.writeHead(code,{"Content-Type":type,"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY","Content-Security-Policy":"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'",...headers});res.end(typeof data==="string"?data:JSON.stringify(data))}
const cookie=(v,age)=>"panel_session="+v+"; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age="+age;
function body(req){return new Promise((resolve,reject)=>{let s="";req.on("data",c=>{s+=c;if(s.length>MAX_BODY){reject(Error("too_large"));req.destroy()}});req.on("end",()=>{try{resolve(JSON.parse(s||"{}"))}catch{reject(Error("invalid_json"))}});req.on("error",reject)})}
function same(req){if(!req.headers.origin)return true;try{return new URL(req.headers.origin).host===req.headers.host}catch{return false}}
function cleanUrl(v){const u=new URL(String(v||""));if(!["https:","http:"].includes(u.protocol)||u.username||u.password)throw Error("url");u.hash="";return u.href}
function auth(req,res){if(valid(req))return false;send(res,401,{error:"Oturum gerekli."});return true}
function inviteLinks(text){const source=String(text||"");const re=/https?:\/\/(?:chat\.whatsapp\.com|(?:www\.)?whatsapp\.com)\/([A-Za-z0-9_-]{22})(?:[?#](?:(?!https?:\/\/)[^\s<>()"]*)?)?/gi;const found=[];let match;while((match=re.exec(source))!==null)found.push("https://chat.whatsapp.com/"+match[1]);return [...new Set(found)]}
function unwrapMessage(message){
 let current=message||{};
 for(let i=0;i<8&&current&&typeof current==="object";i++){
  const next=current.ephemeralMessage?.message||current.viewOnceMessage?.message||current.viewOnceMessageV2?.message||current.viewOnceMessageV2Extension?.message||current.documentWithCaptionMessage?.message||current.editedMessage?.message;
  if(!next)break;
  current=next;
 }
 return current;
}
function messageText(m){
 const c=unwrapMessage(m?.message),parts=[];
 const add=v=>{if(typeof v==="string"&&v.trim())parts.push(v)};
 add(c?.conversation);add(c?.extendedTextMessage?.text);add(c?.imageMessage?.caption);add(c?.videoMessage?.caption);add(c?.documentMessage?.caption);add(c?.documentWithCaptionMessage?.message?.documentMessage?.caption);add(c?.buttonsResponseMessage?.selectedDisplayText);add(c?.listResponseMessage?.title);add(c?.templateButtonReplyMessage?.selectedDisplayText);
 return [...new Set(parts)].join("\n");
}
function inviteCode(url){try{const u=new URL(url);if(!["chat.whatsapp.com","www.whatsapp.com","whatsapp.com"].includes(u.hostname.toLowerCase()))return "";const parts=u.pathname.split("/").filter(Boolean);if(parts.length!==1)return "";const code=parts[0];return /^[A-Za-z0-9_-]{10,}$/.test(code)?code:""}catch{return ""}}
function findInviteByCode(url){const code=inviteCode(url);return code?links.find(item=>inviteCode(item.url)===code):undefined}
let inviteQueryQueue=Promise.resolve(),lastInviteQueryAt=0;const INVITE_QUERY_GAP_MS=12000,INVITE_RETRY_BLOCK_MS=30*60*1000;
async function isActiveInvite(sock,url){
 const code=inviteCode(url);if(!code)return false;
 const run=async()=>{
  if(wa.socket!==sock||wa.state!=="connected")return null;
  const wait=Math.max(0,INVITE_QUERY_GAP_MS-(Date.now()-lastInviteQueryAt));
  if(wait)await new Promise(resolve=>setTimeout(resolve,wait));
  if(wa.socket!==sock||wa.state!=="connected")return null;
  lastInviteQueryAt=Date.now();
  try{const info=await sock.groupGetInviteInfo(code);return !!info?.id}
  catch(e){
   const status=e?.data||e?.output?.statusCode||e?.statusCode||e?.status;
   const msg=String(e?.message||"").toLowerCase();
   if(status===404||status===410||/invite.*(not found|invalid|revoked|expired)|invalid.*invite|gone/.test(msg))return false;
   if(status===500||/not-authorized|rate-overlimit|too many|temporarily unavailable/.test(msg))inviteValidationBlockedUntil=Math.max(inviteValidationBlockedUntil,Date.now()+INVITE_RETRY_BLOCK_MS);
   console.warn("Invite validation deferred; keeping previous status:",JSON.stringify({status:status||null,message:msg||null,outputMessage:e?.output?.payload?.message||e?.output?.payload?.error||null,dataMessage:e?.data?.message||e?.data?.error||null,stackTop:String(e?.stack||"").split("\\n").slice(0,2).join(" | ")}));
   return null;
  }
 };
 const result=inviteQueryQueue.then(run,run);inviteQueryQueue=result.catch(()=>{});return result;
}
async function refreshActiveLinks(sock){
 if(inviteValidationRunning||wa.socket!==sock||wa.state!=="connected"||inviteValidationBlockedUntil>Date.now())return;
 inviteValidationRunning=true;
 try{
  let removed=0,linksChanged=false;
  for(const item of [...links]){
   if(wa.socket!==sock||wa.state!=="connected")break;
   // Already-confirmed links stay active; retry only pending/unverified entries.
   if(activeLinkIds.has(item.id)&&!item.validationPending)continue;
   const wasPending=!!item.validationPending;
   const status=await isActiveInvite(sock,item.url);
   if(status===true){activeLinkIds.add(item.id);item.validationPending=false;}
   else if(status===false){activeLinkIds.delete(item.id);links=links.filter(x=>x.id!==item.id);removed++;linksChanged=true;}
   else {item.validationPending=true;}
   if(wasPending!==!!item.validationPending)linksChanged=true;
   saveActiveStatus();
   if(status===null&&inviteValidationBlockedUntil>Date.now()){console.warn("Invite validation paused after WhatsApp not-authorized response; stored links were preserved.");break}
   await new Promise(resolve=>setTimeout(resolve,1000));
  }
  if(linksChanged)saveLinks();
  if(wa.socket===sock)console.log("Invite link verification complete:",activeLinkIds.size,"confirmed active;",removed,"expired/invalid removed;",links.length,"stored");
 }finally{inviteValidationRunning=false}
}
let groupRefreshRunning=false,groupRefreshAgain=false,groupRefreshTimer=null,groupEventTimer=null,inviteRefreshTimer=null,lastGroupRefreshAt=0,groupRefreshFailures=0,groupRefreshBlockedUntil=0;
// WhatsApp group metadata endpoints are rate-limited; back off after failures.
const GROUP_REFRESH_COOLDOWN_MS=10*60*1000,GROUP_EVENT_DEBOUNCE_MS=90*1000,GROUP_PERIODIC_REFRESH_MS=30*60*1000;
function usableGroupName(value){const name=String(value||"").trim();const key=name.toLocaleLowerCase("tr-TR").replace(/[.!?…]+$/g,"").replace(/\s+/g," ");return name&&!["isimsiz grup","unnamed group","unknown group","grup adı alınamadı","grup bulunamadı","unknown","group","grup"].includes(key)?name:""}
async function refreshGroupList(sock){
 if(groupRefreshRunning){groupRefreshAgain=true;return false}
 const remaining=Math.max(GROUP_REFRESH_COOLDOWN_MS-(Date.now()-lastGroupRefreshAt),groupRefreshBlockedUntil-Date.now());
 if(remaining>0)return false;
 groupRefreshRunning=true;
 try{
  const gs=await sock.groupFetchAllParticipating(),entries=Object.entries(gs||{});
  const previous=new Map(wa.groups.map(g=>[g.id,g]));
  const rows=entries.map(([id,g])=>{
   const old=previous.get(id);
   const name=usableGroupName(g.subject||g.name)||usableGroupName(old?.name);
   return {id,name,participants:g.participants?.length||old?.participants||0};
  });
  // Eksik grup adlarını kontrollü partiler halinde tekrar sorgula.
  const missingRows=rows.filter(row=>!usableGroupName(row.name)).slice(0,12);
  for(const row of missingRows){
   try{
    const meta=await sock.groupMetadata(row.id);
    row.name=usableGroupName(meta?.subject||meta?.name)||usableGroupName(row.name);
    if(meta?.participants?.length)row.participants=meta.participants.length;
   }catch(e){console.warn("Group metadata deferred",row.id,e?.message||String(e))}
   await new Promise(resolve=>setTimeout(resolve,2000));
  }
  wa.groups=rows.map(g=>({...g,name:g.name||"Grup adı alınamadı"})).sort((a,b)=>a.name.localeCompare(b.name,"tr"));
  // Seçimleri koru; yeni gruplar kullanıcı seçmeden izlemeye alınmaz.
  selectedGroups=selectedGroups.filter(id=>rows.some(g=>g.id===id));
  saveConfig();
  atomic(GROUPS_FILE,wa.groups);
  lastGroupRefreshAt=Date.now();groupRefreshFailures=0;groupRefreshBlockedUntil=0;
  const missing=rows.filter(g=>!usableGroupName(g.name)).length;
  console.log("Group list refreshed:",rows.length,"groups;",rows.length-missing,"named;",missing,"unnamed");
  return true;
 }catch(error){
  groupRefreshFailures=Math.min(groupRefreshFailures+1,6);
  const backoff=Math.min(30*60*1000,5*60*1000*Math.pow(2,groupRefreshFailures-1));
  groupRefreshBlockedUntil=Date.now()+backoff;
  console.warn("Group list refresh rate-limited; backing off",Math.round(backoff/60000),"minutes:",error?.message||String(error));
  throw error;
 }finally{
  groupRefreshRunning=false;
  if(groupRefreshAgain&&wa.socket===sock&&wa.state==="connected"){
   groupRefreshAgain=false;
   clearTimeout(groupEventTimer);
   groupEventTimer=setTimeout(()=>{void refreshGroupList(sock).catch(e=>console.warn("Queued group refresh failed",e?.message||String(e)))},GROUP_REFRESH_COOLDOWN_MS);
  }
 }
}
function scheduleInviteRefresh(sock,delay=5*60*1000){
 clearTimeout(inviteRefreshTimer);
 inviteRefreshTimer=setTimeout(async()=>{
  if(wa.socket!==sock||wa.state!=="connected")return;
  try{await refreshActiveLinks(sock)}catch(e){console.warn("Scheduled invite validation failed",e?.message||String(e))}
  if(wa.socket===sock&&wa.state==="connected")scheduleInviteRefresh(sock,Math.max(5*60*1000,inviteValidationBlockedUntil-Date.now()));
 },delay);
}
function scheduleGroupRefresh(sock,delay){
 clearTimeout(groupRefreshTimer);
 groupRefreshTimer=setTimeout(async()=>{
  if(wa.socket!==sock||wa.state!=="connected")return;
  let refreshed=false;
  try{refreshed=await refreshGroupList(sock)}catch(e){console.warn("Scheduled group refresh failed",e?.message||String(e))}
  if(wa.socket!==sock||wa.state!=="connected")return;
  if(refreshed){
   scheduleGroupRefresh(sock,GROUP_PERIODIC_REFRESH_MS);
   return;
  }
  // A blocked/cooldown refresh must retry at the actual unblock time,
  // not fall through to the 30-minute periodic interval.
  const remaining=Math.max(60000,groupRefreshBlockedUntil-Date.now(),GROUP_REFRESH_COOLDOWN_MS-(Date.now()-lastGroupRefreshAt));
  scheduleGroupRefresh(sock,remaining);
 },Math.max(1000,delay));
}
async function startWhatsApp(){
 if(wa.starting||wa.socket)return;wa.starting=true;wa.state="connecting";wa.error=null;
 try{
  const baileys=await import("baileys"),makeSocket=baileys.default||baileys.makeWASocket;
  // Safety: never reset or delete WhatsApp auth state during startup.
  const {state,saveCreds}=await require("./auth-store").useSqliteAuthState({baileys,fs,path,DATA_DIR,AUTH_DIR,AUTH_DB});wa.saveCreds=saveCreds;
  const browser=baileys.Browsers?.macOS?baileys.Browsers.macOS("Desktop"):["Mac OS","Chrome","10.15.7"];
  const sock=makeSocket({auth:state,printQRInTerminal:false,browser,syncFullHistory:true,shouldSyncHistoryMessage:()=>true,markOnlineOnConnect:false});wa.socket=sock;
  let recentHistoryRequested=false,recentHistoryRetryTimer=null;
  const requestRecentGroupMessages=async()=>{
   if(recentHistoryRequested||wa.socket!==sock||wa.state!=="connected")return;
   try{
    const conversationCount=Math.max(300,selectedGroups.length+20),messagesPerConversation=20;
    const proto=baileys.proto||baileys.default?.proto;
    const requestType=proto?.Message?.PeerDataOperationRequestType?.RECENT_CONVERSATIONS_ON_DEMAND_REQUEST;
    if(typeof sock.sendPeerDataOperationMessage!=="function"||requestType==null)throw new Error("Installed Baileys does not expose recent-conversation peer request support");
    const myJid=(baileys.jidNormalizedUser||baileys.default?.jidNormalizedUser)?.(state.creds.me?.id)||state.creds.me?.id;
    const protocolType=proto?.Message?.ProtocolMessage?.Type?.PEER_DATA_OPERATION_REQUEST_MESSAGE;
    if(!myJid||protocolType==null||typeof sock.relayMessage!=="function")throw new Error("Baileys peer-data relay support is unavailable");
    const requestId=await sock.relayMessage(myJid,{protocolMessage:{peerDataOperationRequestMessage:{recentConversationsOnDemandRequest:{conversationCount,messagesPerConversation},peerDataOperationRequestType:requestType},type:protocolType}},{additionalAttributes:{category:"peer",push_priority:"high_force",privacy_sensitive:"1"},additionalNodes:[{tag:"meta",attrs:{appdata:"default"}}]});
    recentHistoryRequested=true;
    console.log("Recent WhatsApp conversations history requested:",JSON.stringify({requestId,conversationCount,messagesPerConversation,selectedGroups:selectedGroups.length,privacySensitive:true}));
   }catch(error){
    console.warn("Recent WhatsApp conversations history request failed:",error?.message||String(error));
    clearTimeout(recentHistoryRetryTimer);
    recentHistoryRetryTimer=setTimeout(()=>{void requestRecentGroupMessages()},10*60*1000);
   }
  };
  sock.ev.on("creds.update",saveCreds);
  sock.ev.on("connection.update",async u=>{
   if(u.qr){try{const QR=await import("qrcode");wa.qr=await (QR.default||QR).toDataURL(u.qr);wa.state="qr"}catch(e){wa.error="QR üretilemedi: "+e.message}}
   if(u.connection==="open"){
    wa.state="connected";wa.qr=null;wa.error=null;
    scheduleGroupRefresh(sock,wa.groups.length?10*60*1000:30000);
    scheduleInviteRefresh(sock);
    if(wa.groups.length)console.log("Using cached WhatsApp group list:",wa.groups.length,"groups; avoiding an unnecessary startup metadata request");
    else try{await refreshGroupList(sock)}catch(e){console.warn("Initial group list refresh deferred:",e.message)}
    try{await refreshActiveLinks(sock)}catch(e){console.warn("Initial invite validation deferred:",e.message)}
    clearTimeout(recentHistoryRetryTimer);
    setTimeout(()=>{void requestRecentGroupMessages()},8000);
   }
   if(u.connection==="close"){clearTimeout(groupRefreshTimer);clearTimeout(groupEventTimer);clearTimeout(inviteRefreshTimer);clearTimeout(recentHistoryRetryTimer);wa.socket=null;wa.qr=null;wa.state="disconnected";const code=u.lastDisconnect?.error?.output?.statusCode;if(code===baileys.DisconnectReason?.loggedOut){wa.state="logged_out";wa.error="WhatsApp oturumu kapatılmış. Yeniden QR eşleştirmesi gerekli."}else{clearTimeout(wa.retry);wa.retry=setTimeout(()=>startWhatsApp(),5000)}}
  });
  const queueGroupRefresh=(eventName)=>{
   if(wa.socket!==sock||wa.state!=="connected")return;
   clearTimeout(groupEventTimer);
   groupEventTimer=setTimeout(()=>{
    void refreshGroupList(sock).catch(e=>console.warn(eventName+" refresh deferred",e?.message||String(e)));
   },GROUP_EVENT_DEBOUNCE_MS);
  };
  sock.ev.on("groups.upsert",()=>queueGroupRefresh("Group upsert"));
  sock.ev.on("groups.update",()=>queueGroupRefresh("Group update"));
  sock.ev.on("group-participants.update",()=>queueGroupRefresh("Group membership"));
  const collectMessages=async(messages,source)=>{
   let linksChanged=false,scanned=0,found=0;
   for(const m of messages||[]){
    const jid=m.key?.remoteJid;
    if(!jid||!jid.endsWith("@g.us")||!selectedGroups.includes(jid))continue;
    scanned++;
    const body=messageText(m);
    for(const raw of inviteLinks(body)){
     try{
      const u=cleanUrl(raw),code=inviteCode(u);
      if(!code||findInviteByCode(u))continue;
      const group=wa.groups.find(g=>g.id===jid);
      // Önce bağlantıyı anında arşivle. WhatsApp doğrulamasını mesaj taramasından ayır:
      // 12 saniyelik doğrulama aralığı geçmiş mesajların toplanmasını yavaşlatmasın.
      links.push({id:crypto.randomUUID(),url:u,note:"",sourceGroup:group?.name||jid,sourceJid:jid,addedAt:new Date().toISOString(),method:source==="history"?"history":"automatic",validationPending:true});
      linksChanged=true;found++;
     }catch(e){console.warn("Invite collection skipped",e?.message||String(e))}
    }
   }
   console.log("Selected-group scan:",source,"messages:",(messages||[]).length,"selected groups:",selectedGroups.length,"matched group messages:",scanned,"new candidates:",found,"stored:",links.length);
   if(linksChanged){
    saveLinks();
    // Arşivleme tamamlandı; aktiflik denetimi ayrı kuyrukta ve kontrollü hızda yürüsün.
    scheduleInviteRefresh(sock,10000);
   }
  };
  // Page backward through group history whenever WhatsApp returns an older-message batch.
  // Keep requests serialized and cap each group at five pages to avoid flooding the linked phone.
  const historyPages=new Map(),historyInFlight=new Set(),historyRequestGroups=new Map();
  let historyRequestQueue=Promise.resolve();
  const requestOlderGroupHistory=message=>{
   const jid=message?.key?.remoteJid,rawTs=message?.messageTimestamp;
   const timestamp=Number(rawTs?.toString?.()??rawTs),pages=historyPages.get(jid)||0;
   if(!jid?.endsWith("@g.us")||!selectedGroups.includes(jid)||!message?.key?.id||!Number.isFinite(timestamp)||timestamp<=0||pages>=5||historyInFlight.has(jid))return;
   historyInFlight.add(jid);
   historyRequestQueue=historyRequestQueue.then(async()=>{
    if(wa.socket!==sock||wa.state!=="connected"){historyInFlight.delete(jid);return}
    await new Promise(resolve=>setTimeout(resolve,3000));
    try{
     if(typeof sock.fetchMessageHistory!=="function")throw new Error("fetchMessageHistory is unavailable");
     const requestId=await sock.fetchMessageHistory(50,message.key,timestamp*1000);
     historyPages.set(jid,pages+1);
     historyRequestGroups.set(requestId,jid);
     console.log("Older group messages requested:",JSON.stringify({group:jid,requestId,count:50,page:pages+1,anchorTimestamp:timestamp}));
    }catch(error){
     historyInFlight.delete(jid);
     console.warn("Older group history request failed:",JSON.stringify({group:jid,message:error?.message||String(error)}));
    }
   });
  };
  const requestOlderHistoryForBatch=messages=>{
   const oldestByGroup=new Map();
   for(const message of messages||[]){
    const jid=message?.key?.remoteJid,rawTs=message?.messageTimestamp;
    const timestamp=Number(rawTs?.toString?.()??rawTs);
    if(!jid?.endsWith("@g.us")||!selectedGroups.includes(jid)||!Number.isFinite(timestamp)||timestamp<=0)continue;
    const old=oldestByGroup.get(jid);
    if(!old||timestamp<old.timestamp)oldestByGroup.set(jid,{message,timestamp});
   }
   for(const entry of oldestByGroup.values())requestOlderGroupHistory(entry.message);
  };
  // Initial and on-demand history chunks are harvested; each response can trigger the next older page.
  sock.ev.on("messaging-history.set",({messages,syncType,progress,peerDataRequestSessionId})=>{
   console.log("WhatsApp history chunk received:",JSON.stringify({syncType:syncType??null,progress:progress??null,messages:messages?.length||0,requestId:peerDataRequestSessionId??null}));
   const requestedGroup=peerDataRequestSessionId?historyRequestGroups.get(peerDataRequestSessionId):null;
   if(requestedGroup){historyRequestGroups.delete(peerDataRequestSessionId);historyInFlight.delete(requestedGroup)}
   void collectMessages(messages,"history").then(()=>{
    if(requestedGroup){
     const older=(messages||[]).filter(m=>m?.key?.remoteJid===requestedGroup).sort((a,b)=>Number(a.messageTimestamp?.toString?.()??a.messageTimestamp)-Number(b.messageTimestamp?.toString?.()??b.messageTimestamp))[0];
     if(older)requestOlderGroupHistory(older);
    }else requestOlderHistoryForBatch(messages);
   });
  });
  sock.ev.on("messaging-history.status",({syncType,status,explicit})=>{console.log("WhatsApp history sync status:",JSON.stringify({syncType:syncType??null,status:status??null,explicit:explicit??null}))});
  sock.ev.on("messages.upsert",({messages,type})=>{
   if(type==="notify"||type==="append"){void collectMessages(messages,"live");requestOlderHistoryForBatch(messages)}
  });
 }catch(e){wa.socket=null;wa.state="error";wa.error=e.message;console.error("WhatsApp startup/auth migration failed:",e?.stack||e);clearTimeout(wa.retry);wa.retry=setTimeout(()=>startWhatsApp(),15000)}
 finally{wa.starting=false}
}
function stopWhatsApp(){clearTimeout(wa.retry);if(wa.socket){try{wa.socket.end(undefined)}catch{}wa.socket=null}wa.state="disconnected";wa.qr=null}
if(process.env.DIAG_ONLY==="1"){
 require("./diag").start({http,fs,path,crypto,DATA_DIR,PASSWORD});
}else{
 load();
 http.createServer(async(req,res)=>{
 const url=new URL(req.url,"http://localhost");
 if(req.method==="GET"&&url.pathname==="/health")return send(res,200,{ok:true,whatsapp:wa.state});
 if(req.method==="POST"&&url.pathname==="/api/login"){if(!same(req))return send(res,403,{error:"Kaynak doğrulanamadı"});const ip=req.socket.remoteAddress||"unknown";global.attempts??=new Map();let a=global.attempts.get(ip)||{n:0,until:0};if(a.until>Date.now())return send(res,429,{error:"Çok fazla deneme. Bekleyin."});try{const b=await body(req),p=Buffer.from(String(b.password||"")),q=Buffer.from(PASSWORD),ok=!!PASSWORD&&p.length===q.length&&crypto.timingSafeEqual(p,q);if(!ok){a.n++;if(a.n>=6){a.n=0;a.until=Date.now()+600000}global.attempts.set(ip,a);return send(res,401,{error:"Şifre hatalı"})}global.attempts.delete(ip);return send(res,200,{ok:true},"application/json; charset=utf-8",{"Set-Cookie":cookie(session(),SESSION_MS/1000)})}catch{return send(res,400,{error:"Geçersiz istek"})}}
 if(req.method==="POST"&&url.pathname==="/api/logout"){if(!same(req))return send(res,403,{error:"Kaynak doğrulanamadı"});return send(res,200,{ok:true},"application/json; charset=utf-8",{"Set-Cookie":cookie("",0)})}
 if(url.pathname.startsWith("/api/")){
  if(auth(req,res))return;
  if(req.method==="GET"&&url.pathname==="/api/status")return send(res,200,{whatsappConnected:wa.state==="connected",state:wa.state,error:wa.error,autoCollection:wa.state==="connected"&&wa.groups.length>0,selectedCount:selectedGroups.length,totalLinks:activeLinkIds.size,storedLinks:links.length,pendingLinks:Math.max(0,links.length-activeLinkIds.size)});
  if(req.method==="GET"&&url.pathname==="/api/whatsapp/qr")return send(res,200,{state:wa.state,qr:wa.qr,error:wa.error});
  if(req.method==="POST"&&url.pathname==="/api/whatsapp/connect"){if(!same(req))return send(res,403,{error:"Kaynak doğrulanamadı"});startWhatsApp();return send(res,202,{ok:true,state:wa.state})}
  if(req.method==="POST"&&url.pathname==="/api/whatsapp/disconnect"){if(!same(req))return send(res,403,{error:"Kaynak doğrulanamadı"});stopWhatsApp();return send(res,200,{ok:true})}
  if(req.method==="GET"&&url.pathname==="/api/groups")return send(res,200,wa.groups.map(g=>({...g,selected:selectedGroups.includes(g.id)})));
  if(req.method==="POST"&&url.pathname==="/api/groups/refresh"){if(!same(req))return send(res,403,{error:"Kaynak doğrulanamadı"});if(wa.state!=="connected"||!wa.socket)return send(res,409,{error:"WhatsApp bağlı değil"});const sock=wa.socket;if(groupRefreshRunning){scheduleGroupRefresh(sock,60000);return send(res,202,{ok:true,queued:true,total:wa.groups.length,named:wa.groups.filter(g=>usableGroupName(g.name)).length,message:"Yenileme sürüyor; liste otomatik güncellenecek."})}try{const refreshed=await refreshGroupList(sock);if(!refreshed){const wait=Math.max(60000,groupRefreshBlockedUntil-Date.now(),GROUP_REFRESH_COOLDOWN_MS-(Date.now()-lastGroupRefreshAt));scheduleGroupRefresh(sock,wait);return send(res,202,{ok:true,queued:true,total:wa.groups.length,named:wa.groups.filter(g=>usableGroupName(g.name)).length,retryInMs:wait,message:"WhatsApp geçici hız sınırı uyguluyor; yenileme sıraya alındı."})}const named=wa.groups.filter(g=>usableGroupName(g.name)).length;return send(res,200,{ok:true,queued:false,total:wa.groups.length,named,missing:wa.groups.length-named})}catch(e){console.error("Manual group refresh failed",e?.stack||e);const wait=Math.max(60000,groupRefreshBlockedUntil-Date.now());scheduleGroupRefresh(sock,wait);return send(res,202,{ok:true,queued:true,total:wa.groups.length,named:wa.groups.filter(g=>usableGroupName(g.name)).length,retryInMs:wait,message:"Yenileme otomatik tekrar denenecek."})}}
  if(req.method==="POST"&&url.pathname==="/api/groups/select"){if(!same(req))return send(res,403,{error:"Kaynak doğrulanamadı"});try{const b=await body(req);if(!Array.isArray(b.ids)||b.ids.some(id=>typeof id!=="string"))return send(res,400,{error:"Geçersiz grup seçimi"});const available=new Set(wa.groups.map(g=>g.id));selectedGroups=[...new Set(b.ids)].filter(id=>available.has(id));saveConfig();return send(res,200,{ok:true,selectedGroups,selectedCount:selectedGroups.length})}catch{return send(res,400,{error:"Geçersiz istek"})}}
  if(req.method==="GET"&&url.pathname==="/api/links")return send(res,200,links.map(x=>({...x,active:activeLinkIds.has(x.id),validationPending:!!x.validationPending||!activeLinkIds.has(x.id)})).sort((a,b)=>b.addedAt.localeCompare(a.addedAt)));
  if(req.method==="POST"&&url.pathname==="/api/links"){if(!same(req))return send(res,403,{error:"Kaynak doğrulanamadı"});try{const b=await body(req),u=cleanUrl(b.url);if(wa.state!=="connected"||!wa.socket)return send(res,503,{error:"Aktif bağlantı doğrulaması için WhatsApp bağlı olmalı"});if(await isActiveInvite(wa.socket,u)!==true)return send(res,400,{error:"Bu WhatsApp davet bağlantısı şu an doğrulanamadı veya aktif değil"});const old=findInviteByCode(u);if(old){activeLinkIds.add(old.id);old.validationPending=false;saveActiveStatus();return send(res,200,{...old,duplicate:true})}const id=crypto.randomUUID(),item={id,url:u,note:String(b.note||"").slice(0,300),sourceGroup:String(b.sourceGroup||"").slice(0,120),addedAt:new Date().toISOString(),method:"manual"};links.push(item);activeLinkIds.add(id);saveLinks();return send(res,201,item)}catch(e){return send(res,e.message==="too_large"?413:400,{error:"Geçerli aktif WhatsApp davet bağlantısı girin"})}}
  if(req.method==="GET"&&url.pathname==="/api/export")return send(res,200,{exportedAt:new Date().toISOString(),links:links.map(x=>({...x,active:activeLinkIds.has(x.id),validationPending:!!x.validationPending||!activeLinkIds.has(x.id)}))},"application/json; charset=utf-8",{"Content-Disposition":"attachment; filename=link-arsivi.json"});
  const del=url.pathname.match(/^\/api\/links\/([a-f0-9-]+)$/i);if(req.method==="DELETE"&&del){if(!same(req))return send(res,403,{error:"Kaynak doğrulanamadı"});const n=links.length;links=links.filter(x=>x.id!==del[1]);if(n!==links.length)saveLinks();return send(res,n===links.length?404:200,{ok:n!==links.length})}
  return send(res,404,{error:"Bulunamadı"});
 }
 if(req.method!=="GET"&&req.method!=="HEAD")return send(res,405,{error:"Method not allowed"});
 let p;try{p=decodeURIComponent(url.pathname)}catch{return send(res,400,"Bad request","text/plain")}
 const file=path.resolve(PUBLIC,p==="/"?"index.html":p.replace(/^\/+/, ""));if(!file.startsWith(PUBLIC+path.sep))return send(res,403,"Forbidden","text/plain");
 fs.readFile(file,(e,data)=>{if(e)return send(res,404,"Not found","text/plain");const ext=path.extname(file),types={".html":"text/html; charset=utf-8",".js":"text/javascript; charset=utf-8",".css":"text/css; charset=utf-8",".svg":"image/svg+xml"};res.writeHead(200,{"Content-Type":types[ext]||"application/octet-stream","Cache-Control":ext===".html"?"no-store":"public, max-age=3600","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY"});res.end(req.method==="HEAD"?undefined:data)});
}).listen(PORT,"0.0.0.0",()=>{console.log("Link panel listening on "+PORT);startWhatsApp()});
}
