
"use strict";
function start({http,fs,path,crypto,DATA_DIR,PASSWORD}){
 const port=Number(process.env.PORT||8080);
 const maxFiles=25;
 const safe=(p)=>p.replace(/\\/g,"/");
 function auth(req,res){
  const supplied=String(req.headers["x-panel-password"]||"");
  const queryToken=new URL(req.url,"http://localhost").searchParams.get("token")||"";
  const expected=process.env.DIAG_TOKEN||PASSWORD||"";
  const candidates=[supplied,queryToken].filter(Boolean);
  const ok=!!expected&&candidates.some(value=>{const a=Buffer.from(value),b=Buffer.from(expected);return a.length===b.length&&crypto.timingSafeEqual(a,b)});
  if(!ok){
   res.writeHead(401,{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","WWW-Authenticate":"PanelPassword"});
   res.end(JSON.stringify({error:"Unauthorized"}));return false;
  }
  return true;
 }
 function statEntry(p){
  try{const s=fs.statSync(p);return {path:safe(p),type:s.isDirectory()?"directory":"file",bytes:s.size,modified:s.mtime.toISOString()}}catch(e){return {path:safe(p),error:e.code||"stat_failed"}}
 }
 function walk(dir,out,depth,stats){
  if(depth>12)return;
  let names;try{names=fs.readdirSync(dir)}catch(e){stats.errors++;return}
  for(const name of names){
   const p=path.join(dir,name);let st;try{st=fs.lstatSync(p)}catch{stats.errors++;continue}
   if(st.isSymbolicLink())continue;
   if(st.isDirectory()){walk(p,out,depth+1,stats);continue}
   if(!st.isFile())continue;
   stats.files++;stats.bytes+=st.size;
   const first=path.relative(DATA_DIR,p).split(path.sep)[0];
   stats.directories[first]??={files:0,bytes:0};
   stats.directories[first].files++;stats.directories[first].bytes+=st.size;
   out.push({path:safe(p),bytes:st.size});
   out.sort((x,y)=>y.bytes-x.bytes);
   if(out.length>50)out.pop();
  }
 }
  const result={mode:"diag-readonly",generatedAt:new Date().toISOString(),readOnly:true,root,disk,importantFiles:items,authBackups:backups,topFiles:all.slice(0,maxFiles),scannedFiles:all.length,scanCapped:all.length>5000};
  console.log("DIAG_REPORT "+JSON.stringify({generatedAt:result.generatedAt,disk:result.disk,importantFiles:result.importantFiles,authBackups:result.authBackups,topFiles:result.topFiles,scannedFiles:result.scannedFiles,scanCapped:result.scanCapped}));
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
module.exports={start};  const all=[],stats={files:0,bytes:0,errors:0,directories:{}};
  walk(DATA_DIR,all,0,stats);
  const backups=names.filter(n=>n.startsWith("whatsapp-auth-backup-")).map(n=>({...statEntry(path.join(DATA_DIR,n)),...(stats.directories[n]||{bytes:0,files:0}),fileCount:(stats.directories[n]||{files:0}).files}));
  const result={mode:"diag-readonly",generatedAt:new Date().toISOString(),readOnly:true,root,disk,importantFiles:items,directories:stats.directories,authBackups:backups,topFiles:all,scannedFiles:stats.files,totalFileBytes:stats.bytes,scanErrors:stats.errors,scanCapped:false};
  console.log("DIAG_REPORT "+JSON.stringify({generatedAt:result.generatedAt,disk:result.disk,importantFiles:result.importantFiles,directories:result.directories,authBackups:result.authBackups,topFiles:result.topFiles,scannedFiles:result.scannedFiles,totalFileBytes:result.totalFileBytes,scanErrors:result.scanErrors}));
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
