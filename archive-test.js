"use strict";
const fs=require("fs"),path=require("path"),os=require("os"),http=require("http"),tar=require("tar");
const {buildDatabaseFromFiles,verifyDatabase}=require("./auth-store");
(async()=>{
 const baileys=await import("baileys"),root=fs.mkdtempSync(path.join(os.tmpdir(),"wa-mig-test-")),auth=path.join(root,"whatsapp-auth");
 fs.mkdirSync(auth);
 const BJ=baileys.BufferJSON||baileys.default?.BufferJSON;
 fs.writeFileSync(path.join(auth,"creds.json"),JSON.stringify({registered:true,me:{id:"x@s.whatsapp.net"},buffer:Buffer.from([1,2,3])},BJ.replacer));
 fs.writeFileSync(path.join(auth,"session-123.json"),JSON.stringify({key:Buffer.from([4,5,6])},BJ.replacer));
 const db=path.join(root,"auth.sqlite"),m=buildDatabaseFromFiles(auth,db,baileys,"backups/test.tar.gz"),v=verifyDatabase(db);
 const archive=path.join(root,"auth.tar.gz");
 await tar.c({cwd:root,gzip:true,portable:true,file:archive},["whatsapp-auth"]);
 let count=0,bytes=0;
 await tar.t({file:archive,gzip:true,strict:true,onentry(e){if(e.type==="File"){count++;bytes+=Number(e.size||0)}}});
 if(count!==m.files||bytes!==m.bytes||v.integrity!=="ok")throw new Error("archive/SQLite check failed");
 console.log("AUTH_MIGRATION_TEST_PASS",JSON.stringify({migrated:m,verified:v,archiveFiles:count,archiveBytes:bytes,tarBytes:fs.statSync(archive).size}));
 http.createServer((q,s)=>{s.writeHead(q.url==="/health"?200:404);s.end("ok")}).listen(Number(process.env.PORT||8080),"0.0.0.0");
})().catch(e=>{console.error("AUTH_MIGRATION_TEST_FAIL",e.stack||e);process.exit(1)});
