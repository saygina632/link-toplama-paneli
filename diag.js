"use strict";
function start({http,fs,path,crypto,DATA_DIR,PASSWORD}){
 const port=Number(process.env.PORT||8080);
 const safe=p=>p.replace(/\\/g,"/");
 function auth(req,res){
  const supplied=String(req.headers["x-panel-password"]||"");
  const queryToken=new URL(req.url,"http://localhost").searchParams.get("token")||"";
  const expected=process.env.DIAG_TOKEN||PASSWORD||"";
  const candidates=[supplied,queryToken].filter(Boolean);
  const ok=!!expected&&candidates.some(value=>{const a=Buffer.from(value),b=Buffer.from(expected);return a.length===b.length&&crypto.timingSafeEqual(a,b)});
  if(!ok){res.writeHead(401,{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","WWW-Authenticate":"PanelPassword"});res.end(JSON.stringify({error:"Unauthorized"}));return false}
  return true;
 }
 function statEntry(p){
  try{const s=fs.statSync(p);return {path:safe(p),type:s.isDirectory()?"directory":"file",bytes:s.size,modified:s.mtime.toISOString()}}
  catch(e){return {path:safe(p),error:e.code||"stat_failed"}}
 }
 function walk(dir,depth,stats,top){
  if(depth>12)return;
  let names;try{names=fs.readdirSync(dir)}catch(e){stats.errors++;return}
  for(const name of names){
   const p=path.join(dir,name);let st;try{st=fs.lstatSync(p)}catch{stats.errors++;continue}
   if(st.isSymbolicLink())continue;
   if(st.isDirectory()){walk(p,depth+1,stats,top);continue}
   if(!st.isFile())continue;
   stats.files++;stats.bytes+=st.size;
   const first=path.relative(DATA_DIR,p).split(path.sep)[0];
   stats.directories[first]??={files:0,bytes:0};
   stats.directories[first].files++;stats.directories[first].bytes+=st.size;
   top.push({path:safe(p),bytes:st.size});
  }
 }
 const server=http.createServer((req,res)=>{
  if(req.method!=="GET"&&req.method!=="HEAD"){res.writeHead(405,{"Allow":"GET, HEAD","Cache-Control":"no-store"});return res.end()}
  const pathname=new URL(req.url,"http://localhost").pathname;
  if(pathname!=="/diag"&&pathname!=="/health"){res.writeHead(404,{"Cache-Control":"no-store"});return res.end()}
  if(pathname==="/health"){res.writeHead(200,{"Content-Type":"application/json"});return res.end(JSON.stringify({ok:true,mode:"diag-readonly"}))}
  if(!auth(req,res))return;
  const root=statEntry(DATA_DIR),items=[];
  let disk=null;
  try{const s=fs.statfsSync(DATA_DIR);disk={blockSize:s.bsize,totalBytes:s.blocks*s.bsize,freeBytes:s.bfree*s.bsize,availableBytes:s.bavail*s.bsize,totalInodes:s.files,freeInodes:s.ffree,availableInodes:s.favail}}
  catch(e){disk={error:e.code||"statfs_failed"}}
  for(const name of ["whatsapp-auth","links.json","panel-config.json"]){
   const p=path.join(DATA_DIR,name);
   try{const s=fs.lstatSync(p);items.push({name,type:s.isDirectory()?"directory":"file",bytes:s.isDirectory()?null:s.size})}
   catch(e){items.push({name,present:false,error:e.code||"not_found"})}
  }
  let names=[];try{names=fs.readdirSync(DATA_DIR)}catch{}
  const stats={files:0,bytes:0,errors:0,directories:{}},top=[];
  walk(DATA_DIR,0,stats,top);
  top.sort((a,b)=>b.bytes-a.bytes);
  const backups=names.filter(n=>n.startsWith("whatsapp-auth-backup-")).map(n=>({...statEntry(path.join(DATA_DIR,n)),...(stats.directories[n]||{bytes:0,files:0}),fileCount:(stats.directories[n]||{files:0}).files}));
  const backupComparison=[];
  for(const backupName of names.filter(n=>n.startsWith("whatsapp-auth-backup-"))){
   const backupRoot=path.join(DATA_DIR,backupName),authRoot=path.join(DATA_DIR,"whatsapp-auth");
   const comparison={backupName,files:0,identical:0,different:0,missingFromCurrent:0,errors:0};
   const compare=(dir,relative="")=>{
    let entries;try{entries=fs.readdirSync(dir)}catch{comparison.errors++;return}
    for(const entry of entries){
     const bp=path.join(dir,entry),rel=path.join(relative,entry),ap=path.join(authRoot,rel);
     let st;try{st=fs.lstatSync(bp)}catch{comparison.errors++;continue}
     if(st.isSymbolicLink())continue;
     if(st.isDirectory()){compare(bp,rel);continue}
     if(!st.isFile())continue;
     comparison.files++;
     try{const current=fs.readFileSync(ap),backup=fs.readFileSync(bp);if(current.equals(backup))comparison.identical++;else comparison.different++}
     catch(e){if(e.code==="ENOENT")comparison.missingFromCurrent++;else comparison.errors++}
    }
   };
   compare(backupRoot);
   comparison.allIdentical=comparison.files>0&&comparison.identical===comparison.files&&comparison.errors===0;
   backupComparison.push(comparison);
  }
  const result={mode:"diag-readonly",generatedAt:new Date().toISOString(),readOnly:true,root,disk,importantFiles:items,directories:stats.directories,authBackups:backups,backupComparison,topFiles:top.slice(0,50),scannedFiles:stats.files,totalFileBytes:stats.bytes,scanErrors:stats.errors,scanCapped:false};
  console.log("DIAG_REPORT "+JSON.stringify(result));
  res.writeHead(200,{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY"});
  res.end(JSON.stringify(result,null,2));
 });
 server.listen(port,"0.0.0.0",()=>{
  console.log("Read-only diagnostics listening on "+port);
  const req={method:"GET",url:"/diag?token="+encodeURIComponent(process.env.DIAG_TOKEN||""),headers:{}};
  const res={writeHead(){},end(data){console.log("DIAG_REPORT "+String(data||""));}};
  server.emit("request",req,res);
 });
}
module.exports={start};
