"use strict";
const fs = require("fs");
const path = require("path");
const os = require("os");
const tar = require("tar");
const Database = require("better-sqlite3");
const { S3Client, PutObjectCommand, HeadObjectCommand, GetObjectCommand } = require("@aws-sdk/client-s3");
const { CreateMultipartUploadCommand, UploadPartCommand, CompleteMultipartUploadCommand, AbortMultipartUploadCommand } = require("@aws-sdk/client-s3");
const { pipeline } = require("stream/promises");

const ARCHIVE_KEY = "backups/whatsapp-auth-initial.tar.gz";
const fixFileName = file => file.replace(/\//g, "__").replace(/:/g, "-");

function walkFiles(root) {
  const out = [];
  function walk(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, ent.name);
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) walk(abs);
      else if (ent.isFile()) out.push({ abs, relative: path.relative(root, abs) });
    }
  }
  if (fs.existsSync(root)) walk(root);
  return out;
}

function legacyNames(dataDir) {
  return fs.readdirSync(dataDir).filter(name => name === "whatsapp-auth" || name.startsWith("whatsapp-auth-backup-"));
}

function legacyInventory(dataDir) {
  const files = [];
  for (const name of legacyNames(dataDir)) files.push(...walkFiles(path.join(dataDir, name)));
  return { files: files.length, bytes: files.reduce((n, f) => n + fs.statSync(f.abs).size, 0) };
}

function makeS3() {
  const required = ["AUTH_ARCHIVE_ENDPOINT","AUTH_ARCHIVE_BUCKET","AUTH_ARCHIVE_ACCESS_KEY_ID","AUTH_ARCHIVE_SECRET_ACCESS_KEY"];
  for (const name of required) if (!process.env[name]) throw new Error("Missing archive configuration: " + name);
  return {
    client: new S3Client({
      region: process.env.AUTH_ARCHIVE_REGION || "auto",
      endpoint: process.env.AUTH_ARCHIVE_ENDPOINT,
      forcePathStyle: false,
      credentials: {
        accessKeyId: process.env.AUTH_ARCHIVE_ACCESS_KEY_ID,
        secretAccessKey: process.env.AUTH_ARCHIVE_SECRET_ACCESS_KEY
      }
    }),
    bucket: process.env.AUTH_ARCHIVE_BUCKET
  };
}

async function downloadArchive(client, bucket, key, target) {
  const response = await client.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
  await pipeline(response.Body, fs.createWriteStream(target, { mode: 0o600 }));
}

async function verifyArchive(archivePath, expected) {
  let files = 0, bytes = 0;
  await tar.t({
    file: archivePath,
    gzip: true,
    strict: true,
    onentry(entry) {
      if (entry.type === "File" || entry.type === "OldFile" || entry.type === "ContiguousFile") {
        files++;
        bytes += Number(entry.size || 0);
      }
    }
  });
  if (files !== expected.files || bytes !== expected.bytes) {
    throw new Error("Archive verification mismatch: expected " + expected.files + " files/" + expected.bytes + " bytes, got " + files + "/" + bytes);
  }
  return { files, bytes };
}

async function restoreLegacyFromArchive(dataDir, archivePath) {
  for (const name of legacyNames(dataDir)) {
    fs.rmSync(path.join(dataDir, name), { recursive: true, force: true });
  }
  await tar.x({ file: archivePath, cwd: dataDir, gzip: true, strict: true });
  const restored = legacyInventory(dataDir);
  if (!restored.files) throw new Error("Verified archive did not restore WhatsApp auth files.");
  return restored;
}

async function createOrVerifyArchive(dataDir) {
  const { client, bucket } = makeS3();
  const local = path.join(os.tmpdir(), "wa-auth-archive-verify-" + process.pid + ".tar.gz");
  let head = null;
  try {
    head = await client.send(new HeadObjectCommand({ Bucket: bucket, Key: ARCHIVE_KEY }));
  } catch (error) {
    const status = error?.$metadata?.httpStatusCode;
    if (status !== 404 && error?.name !== "NotFound" && error?.name !== "NoSuchKey") throw error;
  }

  if (head) {
    const expected = { files: Number(head.Metadata?.authfiles), bytes: Number(head.Metadata?.authbytes) };
    if (!Number.isFinite(expected.files) || !Number.isFinite(expected.bytes) || expected.files < 1) {
      throw new Error("Existing WhatsApp archive has no valid verification manifest; refusing to overwrite it.");
    }
    await downloadArchive(client, bucket, ARCHIVE_KEY, local);
    const verified = await verifyArchive(local, expected);
    const current = legacyInventory(dataDir);
    if (current.files !== expected.files || current.bytes !== expected.bytes) {
      const restored = await restoreLegacyFromArchive(dataDir, local);
      if (restored.files !== expected.files || restored.bytes !== expected.bytes) {
        throw new Error("Restored WhatsApp auth archive does not match its verification manifest.");
      }
    }
    return { client, bucket, key: ARCHIVE_KEY, local, expected, verified, archiveBytes: head.ContentLength || 0 };
  }

  const names = legacyNames(dataDir);
  const expected = legacyInventory(dataDir);
  if (!names.includes("whatsapp-auth") || !fs.existsSync(path.join(dataDir, "whatsapp-auth", "creds.json"))) {
    throw new Error("Current WhatsApp credentials file is missing; refusing migration.");
  }
  const uploadSource = path.join(os.tmpdir(), "wa-auth-archive-upload-" + process.pid + ".tar.gz");
  try {
    await tar.c({ cwd: dataDir, gzip: true, portable: true, file: uploadSource }, names);
    // Stream the archive as explicit S3 multipart parts. This avoids the
    // lib-storage stream chunk conversion failure seen on the Railway runtime.
    const created = await client.send(new CreateMultipartUploadCommand({
      Bucket: bucket, Key: ARCHIVE_KEY, ContentType: "application/gzip",
      Metadata: { authfiles: String(expected.files), authbytes: String(expected.bytes), version: "1" }
    }));
    const uploadId = created.UploadId;
    if (!uploadId) throw new Error("S3 did not return a multipart upload id.");
    const parts = [];
    try {
      const input = fs.createReadStream(uploadSource, { highWaterMark: 5 * 1024 * 1024 });
      let partNumber = 1;
      for await (const chunk of input) {
        const body = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        const uploaded = await client.send(new UploadPartCommand({
          Bucket: bucket, Key: ARCHIVE_KEY, UploadId: uploadId,
          PartNumber: partNumber, Body: body, ContentLength: body.length
        }));
        if (!uploaded.ETag) throw new Error("S3 multipart part did not return an ETag.");
        parts.push({ ETag: uploaded.ETag, PartNumber: partNumber });
        partNumber++;
      }
      if (!parts.length) throw new Error("WhatsApp auth archive is empty.");
      await client.send(new CompleteMultipartUploadCommand({
        Bucket: bucket, Key: ARCHIVE_KEY, UploadId: uploadId,
        MultipartUpload: { Parts: parts }
      }));
    } catch (uploadError) {
      try { await client.send(new AbortMultipartUploadCommand({ Bucket: bucket, Key: ARCHIVE_KEY, UploadId: uploadId })); } catch {}
      throw uploadError;
    }
    head = await client.send(new HeadObjectCommand({ Bucket: bucket, Key: ARCHIVE_KEY }));
    if (!head.ContentLength || head.ContentLength < 100) throw new Error("Uploaded auth archive is unexpectedly small.");
    await downloadArchive(client, bucket, ARCHIVE_KEY, local);
    const verified = await verifyArchive(local, expected);
    if (fs.statSync(uploadSource).size !== head.ContentLength) throw new Error("Remote archive size does not match the uploaded archive.");
    return { client, bucket, key: ARCHIVE_KEY, local, expected, verified, archiveBytes: head.ContentLength };
  } finally {
    fs.rmSync(uploadSource, { force: true });
  }
}

function buildDatabaseFromFiles(authDir, tempDbPath, baileys, backupKey) {
  if (!fs.existsSync(path.join(authDir, "creds.json"))) throw new Error("creds.json not found; refusing to initialize an empty WhatsApp session.");
  const files = walkFiles(authDir);
  const BufferJSON = baileys.BufferJSON || baileys.default?.BufferJSON;
  if (!BufferJSON) throw new Error("Baileys BufferJSON export is unavailable.");
  fs.rmSync(tempDbPath, { force: true });
  const db = new Database(tempDbPath);
  try {
    db.pragma("journal_mode = DELETE");
    db.pragma("synchronous = FULL");
    db.exec("CREATE TABLE auth_records (filename TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE auth_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);");
    const insert = db.prepare("INSERT INTO auth_records(filename,value) VALUES(?,?)");
    const meta = db.prepare("INSERT INTO auth_meta(key,value) VALUES(?,?)");
    const tx = db.transaction(() => {
      for (const file of files) {
        const raw = fs.readFileSync(file.abs, "utf8");
        if (file.relative.endsWith(".json")) JSON.parse(raw, BufferJSON.reviver);
        if (file.relative === "creds.json") {
          const parsed = JSON.parse(raw, BufferJSON.reviver);
          if (!parsed || typeof parsed !== "object") throw new Error("creds.json is invalid.");
        }
        insert.run(file.relative, raw);
      }
      meta.run("archiveKey", backupKey);
      meta.run("migratedFiles", String(files.length));
      meta.run("migratedAt", new Date().toISOString());
    });
    tx();
    const integrity = db.pragma("integrity_check", { simple: true });
    const count = db.prepare("SELECT COUNT(*) AS n FROM auth_records").get().n;
    if (integrity !== "ok" || count !== files.length) throw new Error("SQLite migration validation failed.");
    return { files: count, bytes: files.reduce((n, f) => n + fs.statSync(f.abs).size, 0), integrity };
  } finally {
    db.close();
  }
}

function verifyDatabase(dbPath) {
  const db = new Database(dbPath, { readonly: true, fileMustExist: true });
  try {
    // A read-only SQLite connection may need temporary storage while running
    // integrity_check. Keep that temporary work in memory so a full/read-only
    // Railway volume cannot make a healthy auth database look corrupt.
    db.pragma("temp_store = MEMORY");
    const integrity = db.pragma("integrity_check", { simple: true });
    const creds = db.prepare("SELECT value FROM auth_records WHERE filename='creds.json'").get();
    const meta = db.prepare("SELECT value FROM auth_meta WHERE key='archiveKey'").get();
    const count = db.prepare("SELECT COUNT(*) AS n FROM auth_records").get().n;
    if (integrity !== "ok" || !creds || !meta || !count) throw new Error("SQLite auth database did not pass integrity/credential checks.");
    JSON.parse(creds.value);
    return { integrity, count, archiveKey: meta.value };
  } finally {
    db.close();
  }
}

function removeLegacyFolders(dataDir) {
  for (const name of legacyNames(dataDir)) {
    fs.rmSync(path.join(dataDir, name), { recursive: true, force: false });
  }
}

async function useSqliteAuthState({ baileys, DATA_DIR, AUTH_DIR, AUTH_DB }) {
  const BufferJSON = baileys.BufferJSON || baileys.default?.BufferJSON;
  const proto = baileys.proto || baileys.default?.proto;
  if (!BufferJSON) throw new Error("Baileys BufferJSON export is unavailable.");
  fs.mkdirSync(DATA_DIR, { recursive: true });

  if (fs.existsSync(AUTH_DB)) {
    try { verifyDatabase(AUTH_DB); }
    catch (error) {
      if (fs.existsSync(AUTH_DIR)) throw error;
      const backup = await createOrVerifyArchive(DATA_DIR);
      try { fs.rmSync(AUTH_DB, { force: true }); await restoreLegacyFromArchive(DATA_DIR, backup.local); }
      finally { fs.rmSync(backup.local, { force: true }); }
    }
  }

  if (!fs.existsSync(AUTH_DB)) {
    const backup = await createOrVerifyArchive(DATA_DIR);
    const tempDb = path.join(os.tmpdir(), "wa-auth-migration-" + process.pid + ".sqlite");
    let legacyRemovalStarted = false;
    try {
      const migrated = buildDatabaseFromFiles(AUTH_DIR, tempDb, baileys, backup.key);
      // Only after a verified remote archive and a validated temporary SQLite database may legacy files be removed.
      legacyRemovalStarted = true;
      removeLegacyFolders(DATA_DIR);
      fs.copyFileSync(tempDb, AUTH_DB);
      const check = verifyDatabase(AUTH_DB);
      console.log("WhatsApp auth migration verified:", JSON.stringify({ archiveKey: backup.key, archiveBytes: backup.archiveBytes, archivedFiles: backup.verified.files, migratedFiles: migrated.files, sqliteFiles: check.count, integrity: check.integrity }));
    } catch (error) {
      if (legacyRemovalStarted && fs.existsSync(backup.local)) {
        try {
          fs.rmSync(AUTH_DB, { force: true });
          await restoreLegacyFromArchive(DATA_DIR, backup.local);
        } catch (restoreError) { console.error("Local archive restore failed:", restoreError.message); }
      }
      throw error;
    } finally {
      fs.rmSync(tempDb, { force: true });
      fs.rmSync(backup.local, { force: true });
    }
  } else {
    const check = verifyDatabase(AUTH_DB);
    const { client, bucket } = makeS3();
    await client.send(new HeadObjectCommand({ Bucket: bucket, Key: check.archiveKey }));
    if (fs.existsSync(AUTH_DIR)) removeLegacyFolders(DATA_DIR);
  }

  const db = new Database(AUTH_DB);
  db.pragma("journal_mode = DELETE");
  db.pragma("synchronous = FULL");
  const get = db.prepare("SELECT value FROM auth_records WHERE filename=?");
  const upsert = db.prepare("INSERT INTO auth_records(filename,value) VALUES(?,?) ON CONFLICT(filename) DO UPDATE SET value=excluded.value");
  const remove = db.prepare("DELETE FROM auth_records WHERE filename=?");
  const credsRow = get.get("creds.json");
  if (!credsRow) { db.close(); throw new Error("SQLite auth database has no credentials; refusing new QR session."); }
  const creds = JSON.parse(credsRow.value, BufferJSON.reviver);
  const state = {
    creds,
    keys: {
      get: async (type, ids) => {
        const data = {};
        for (const id of ids) {
          const filename = fixFileName(type + "-" + id + ".json");
          const row = get.get(filename);
          let value = row ? JSON.parse(row.value, BufferJSON.reviver) : null;
          if (type === "app-state-sync-key" && value && proto?.Message?.AppStateSyncKeyData?.fromObject) {
            value = proto.Message.AppStateSyncKeyData.fromObject(value);
          }
          data[id] = value;
        }
        return data;
      },
      set: async data => {
        const tx = db.transaction(() => {
          for (const category of Object.keys(data)) {
            for (const id of Object.keys(data[category] || {})) {
              const filename = fixFileName(category + "-" + id + ".json");
              const value = data[category][id];
              if (value == null) remove.run(filename);
              else upsert.run(filename, JSON.stringify(value, BufferJSON.replacer));
            }
          }
        });
        tx();
      }
    }
  };
  const saveCreds = async () => {
    upsert.run("creds.json", JSON.stringify(creds, BufferJSON.replacer));
  };
  return { state, saveCreds };
}

module.exports = { useSqliteAuthState, buildDatabaseFromFiles, verifyDatabase, fixFileName };
