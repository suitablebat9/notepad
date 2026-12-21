import { randomBytes, scryptSync, timingSafeEqual, createHash } from 'node:crypto';

const sessionTtl = 43200;
const limit = 1_100_000;
const security = {
  'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store',
  'x-content-type-options': 'nosniff', 'referrer-policy': 'same-origin',
  'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};
class Http extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const fail = (status, message) => { throw new Http(status, message); };
const result = (value, status = 200, cookies = []) => {
  const headers = new Headers(security);
  for (const cookie of cookies) headers.append('set-cookie', cookie);
  return new Response(JSON.stringify(value), {status, headers});
};
const sql = (db, query, ...args) => db.prepare(query).bind(...args);
const one = (db, query, ...args) => sql(db, query, ...args).first();
const exec = (db, query, ...args) => sql(db, query, ...args).run();
const all = async (db, query, ...args) => (await sql(db, query, ...args).all()).results;
const sha = (value) => createHash('sha256').update(value).digest('hex');
const hex = (n) => randomBytes(n).toString('hex');
const sessionToken = () => randomBytes(32).toString('base64url');
const seconds = () => Math.floor(Date.now()/1000);
const cookie = (request, name) => request.headers.get('cookie')?.split(';').map(v=>v.trim()).find(v=>v.startsWith(name+'='))?.slice(name.length+1);
const cookieHeader = (name, value, age) => name+'='+value+'; HttpOnly; SameSite=Strict; Path=/; Secure; Max-Age='+age;
function passwordHash(value, salt=hex(16)) {
  return salt+':'+scryptSync(value, Buffer.from(salt,'hex'), 64, {N:16384,r:8,p:1}).toString('hex');
}
function matches(value, stored) {
  if (typeof stored !== 'string' || !/^[\da-f]{32}:[\da-f]{128}$/.test(stored)) return false;
  return timingSafeEqual(Buffer.from(passwordHash(value, stored.split(':')[0])),Buffer.from(stored));
}
function field(obj, key, max, fallback) {
  const value = Object.hasOwn(obj,key) ? obj[key] : fallback;
  if (typeof value !== 'string' || value.length > max && Array.from(value).length > max)
    fail(400, 'Invalid '+key+' (maximum '+max+' characters).');
  return value;
}
async function payload(request) {
  if (request.headers.get('content-type')?.split(';')[0] !== 'application/json') fail(415,'JSON required.');
  if (Number(request.headers.get('content-length')) > limit) fail(413,'Request too large.');
  const reader=request.body?.getReader(), chunks=[]; let used=0;
  if (reader) {
    for (;;) {
      const {done,value}=await reader.read(); if(done)break;
      used+=value.length;
      if(used>limit){ await reader.cancel(); fail(413,'Request too large.'); }
      chunks.push(value);
    }
  }
  let data={};
  try { if(used)data=JSON.parse(Buffer.concat(chunks,used).toString('utf8')); }
  catch { fail(400,'Invalid request.'); }
  if (!data || typeof data!=='object' || Array.isArray(data)) fail(400,'JSON object required.');
  return data;
}
function canDelete(s,row) { return Boolean(s?.admin || (s?.owner && s.owner===row.owner)); }
function safeNote(s,n) { const {owner,...visible}=n; return {...visible,can_delete:canDelete(s,n)}; }
async function readSession(db,request) {
  const raw=cookie(request,'session');
  return raw && /^[\w-]{43}$/.test(raw) ? one(db,'SELECT * FROM api_sessions WHERE token=? AND expires>?',sha(raw),seconds()) : null;
}
async function createSession(db,request,previous,admin=false) {
  const raw=sessionToken(), csrf=sessionToken(), now=seconds();
  let owner=cookie(request,'notepad_owner');
  if (!owner || !/^[\da-f]{64}$/.test(owner)) owner=hex(32);
  const jobs=[];
  if(previous)jobs.push(sql(db,'DELETE FROM api_sessions WHERE token=?',previous.token));
  // Index-backed expiry cleanup is capped so a single request cannot sweep the database.
  jobs.push(sql(db,'DELETE FROM api_sessions WHERE rowid IN (SELECT rowid FROM api_sessions WHERE expires<=? LIMIT 32)',now));
  jobs.push(sql(db,'INSERT INTO api_sessions(token, owner, admin, csrf, expires) VALUES(?,?,?,?,?)',sha(raw),sha(owner),Number(admin),csrf,now+sessionTtl));
  await db.batch(jobs);
  return result({ok:true,admin,csrf},200,[cookieHeader('session',raw,sessionTtl),cookieHeader('notepad_owner',owner,31536000)]);
}
async function throttle(db,request) {
  const now=seconds(), bucket=Math.floor(now/300), who=sha(request.headers.get('cf-connecting-ip') || 'local');
  const ticket=await one(db,'INSERT INTO api_attempts(client,bucket,n) VALUES(?,?,1) ON CONFLICT(client,bucket) DO UPDATE SET n=n+1 WHERE n<15 RETURNING n',who,bucket);
  if (!ticket) fail(429,'Too many attempts. Try again in five minutes.');
  await exec(db,'DELETE FROM api_attempts WHERE rowid IN (SELECT rowid FROM api_attempts WHERE bucket<? LIMIT 32)',bucket-1);
}
const accessQuery = 'SELECT id, name, password, version, owner FROM channels WHERE id=?';
async function grant(db,s,cid,version) {
  await exec(db,'INSERT INTO api_grants(token,channel,version) SELECT ?,?,? WHERE EXISTS (SELECT 1 FROM api_sessions WHERE token=? AND expires>?) AND EXISTS (SELECT 1 FROM channels WHERE id=? AND version=?) ON CONFLICT(token,channel) DO UPDATE SET version=excluded.version',s.token,cid,version,s.token,seconds(),cid,version);
}
async function requireChannel(db,s,cid) {
  const ch=await one(db,accessQuery,cid);
  if(!ch)fail(404,'Channel not found.');
  if(ch.password && !s?.admin && !await one(db,'SELECT 1 AS ok FROM api_grants WHERE token=? AND channel=? AND version=?',s?.token??'',cid,ch.version)) fail(403,'Unlock this channel first.');
  return ch;
}
const currentChannel='EXISTS (SELECT 1 FROM channels WHERE id=? AND version=?)';
function checkMutation(row) { if(!row.meta.changes)fail(409,'Channel or note access changed. Reload and try again.'); }
export async function handle(request,env) {
  try { return await route(request,env); }
  catch (error) {
    if(error instanceof Http)return result({error:error.message},error.status);
    if(/UNIQUE constraint failed:\s*channels\.name/i.test(String(error?.message))) return result({error:'That channel name already exists.'},409);
    return result({error:'Server error. Please retry.'},500);
  }
}
async function route(request,env) {
  const url=new URL(request.url), method=request.method;
  const db=env.NOTEPAD_DB?.withSession?.('first-primary') ?? env.NOTEPAD_DB;
  if(!db) fail(503,'Notes storage is not configured.');
  const path=url.pathname;
  if(!['GET','POST','PUT','DELETE'].includes(method))fail(405,'Method not allowed.');
  const s=await readSession(db,request);
  let d={};
  if(method!=='GET'){
    const origin=request.headers.get('origin');
    if(origin && origin!==url.origin) fail(403,'Origin not allowed.');
    if(path!=='/api/login' && (!s || request.headers.get('x-csrf-token')!==s.csrf))fail(403,'Session expired. Reload the page.');
    d=await payload(request);
  }
  if(path==='/api/session' && method==='GET'){
    return s ? result({admin:!!s.admin, csrf:s.csrf}) : createSession(db,request,null);
  }
  if(path==='/api/login' && method==='POST'){
    // Browser requests must come from the current site (or a trusted same-origin API client with no Origin).
    await throttle(db,request);
    const current=await one(db,"SELECT value FROM settings WHERE key='admin'");
    if(!matches(field(d,'password',1024),current?.value))fail(401,'Incorrect admin password.');
    return createSession(db,request,s,true);
  }
  if(path==='/api/logout' && method==='POST') return createSession(db,request,s);
  if(path==='/api/channels'){
    if(method==='GET'){
      const rows=await all(db,'SELECT c.id,c.name,c.owner,c.version,c.password IS NOT NULL AS locked,(SELECT count(*) FROM notes n WHERE n.channel=c.id) AS count,(g.version=c.version) AS granted FROM channels c LEFT JOIN api_grants g ON g.channel=c.id AND g.token=? ORDER BY c.name',s?.token??'');
      return result(rows.map(c=>({id:c.id,name:c.name,locked:!!c.locked,accessible:!c.locked||!!s?.admin||!!c.granted,count:c.count,version:c.version,can_delete:canDelete(s,c)})));
    }
    if(method==='POST'){
      const name=field(d,'name',60).trim();
      if(!name)fail(400,'Enter a channel name.');
      const pw=field(d,'password',1024,'');
      if(pw)await throttle(db,request);
      const id=hex(12);
      await db.batch([
        sql(db,'INSERT INTO channels(id,name,password,owner) VALUES(?,?,?,?)',id,name,pw?passwordHash(pw):null,s.owner),
        sql(db,'INSERT INTO api_grants(token,channel,version) VALUES(?,?,1)',s.token,id)
      ]);
      return result({id},201);
    }
  }
  const p=path.split('/').filter(Boolean);
  if(p[0]!=='api' || !p[2]) fail(404,'Not found.');
  if(p[1]==='channels' && (p.length===3 || p.length===4)){
    const id=p[2];
    if(p.length===4 && p[3]==='unlock' && method==='POST'){
      const ch=await one(db,accessQuery,id);
      if(!ch)fail(404,'Channel not found.');
      if(ch.password){
        await throttle(db,request);
        if(!matches(field(d,'password',1024),ch.password))fail(401,'Incorrect channel password.');
      }
      await grant(db,s,id,ch.version);
      return result({ok:true});
    }
    const ch=await requireChannel(db,s,id);
    if(p.length===3 && method==='DELETE'){
      if(!canDelete(s,ch))fail(403,'Only the creator or an administrator can delete this item.');
      checkMutation(await exec(db,'DELETE FROM channels WHERE id=? AND version=?',id,ch.version));
      return result({ok:true});
    }
    if(p.length===3 && method==='PUT'){
      if(!s.admin)fail(403,'Administrator access required.');
      const name=field(d,'name',60).trim(); if(!name)fail(400,'Enter a channel name.');
      if(Object.hasOwn(d,'password')){
        const pw=field(d,'password',1024);
        checkMutation(await exec(db,'UPDATE channels SET name=?,password=?,version=version+1 WHERE id=? AND version=?',name,pw?passwordHash(pw):null,id,ch.version));
      }else checkMutation(await exec(db,'UPDATE channels SET name=? WHERE id=? AND version=?',name,id,ch.version));
      return result({ok:true});
    }
    if(p.length===4 && p[3]==='notes'){
      if(method==='GET'){
        const rows=await all(db,'SELECT * FROM notes WHERE channel=? AND '+currentChannel+' ORDER BY updated DESC',id,id,ch.version);
        return result(rows.map(n=>safeNote(s,n)));
      }
      if(method==='POST'){
        const nid=hex(12),title=field(d,'title',120,'Untitled note'),body=field(d,'body',1000000,'');
        checkMutation(await exec(db,'INSERT INTO notes(id,channel,title,body,updated,owner) SELECT ?,?,?,?,?,? WHERE '+currentChannel,
          nid,id,title,body,Date.now()/1000,s.owner,id,ch.version));
        return result({id:nid},201);
      }
    }
  }
  if(p[1]==='notes' && p.length===3 && ['DELETE','PUT'].includes(method)){
    const id=p[2], n=await one(db,'SELECT * FROM notes WHERE id=?',id);
    if(!n)fail(404,'Note not found.');
    const ch=await requireChannel(db,s,n.channel);
    if(method==='DELETE'){
      if(!canDelete(s,n))fail(403,'Only the creator or an administrator can delete this item.');
      checkMutation(await exec(db,'DELETE FROM notes WHERE id=? AND '+currentChannel,id,ch.id,ch.version));
      return result({ok:true});
    }
    const title=field(d,'title',120).trim()||'Untitled note', body=field(d,'body',1000000);
    if(!Number.isSafeInteger(d.version))fail(400,'Invalid version.');
    const saved=await one(db,'UPDATE notes SET title=?,body=?,version=version+1,updated=? WHERE id=? AND version=? AND '+currentChannel+' RETURNING *',title,body,Date.now()/1000,id,d.version,ch.id,ch.version);
    if(!saved)fail(409,'This note changed on another device. Copy your draft, then reload the latest version.');
    return result(safeNote(s,saved));
  }
  fail(404,'Not found.');
}
