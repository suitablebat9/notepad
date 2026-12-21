import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import {readFile} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';

const api = await readFile(new URL('../api.mjs',import.meta.url),'utf8');
const migration=await readFile(new URL('../../migrations/0001_notepad.sql',import.meta.url),'utf8');
const legacy=process.env.LEGACY_SQL ? await readFile(process.env.LEGACY_SQL,'utf8') : '';
const fixture=execFileSync('python3',['-c',[
'import hashlib,json',
'def h(v):',
' s="32"*16',
' return s+":"+hashlib.scrypt(v.encode(),salt=bytes.fromhex(s),n=16384,r=8,p=1).hex()',
'print(json.dumps([h("a synthetic admin pass"),h("fixture-channel-pass"),hashlib.sha256(("a"*64).encode()).hexdigest()]))'
].join('\n')],{encoding:'utf8'});
const [adminHash,channelHash,ownerId]=JSON.parse(fixture);
const miniflare = new Miniflare(convertV4MiniflareOptions({
  modules:[{type:'ESModule',path:'worker.mjs',contents:"import {handle} from './api.mjs'; export default {fetch:handle}"},
           {type:'ESModule',path:'api.mjs',contents:api}],
  compatibilityDate:'2026-12-17',d1Databases:['NOTEPAD_DB'],
}));
try {
  const db=await miniflare.getD1Database('NOTEPAD_DB');
  for(const stmt of migration.split(';').map(s=>s.trim()).filter(Boolean))await db.prepare(stmt).run();
  if(legacy) {
    for (const line of legacy.split('\n').filter(l=>l.startsWith('INSERT INTO '))) await db.prepare(line).run();
  } else {
    await db.prepare("INSERT INTO settings VALUES ('admin',?)").bind(adminHash).run();
    await db.prepare("INSERT INTO channels(id,name,password,owner) VALUES ('imported','Imported fixture',?,?)").bind(channelHash,ownerId).run();
    await db.prepare("INSERT INTO notes(id,channel,title,body,updated,owner) VALUES ('fixture','imported','Saved title','Synthetic original',1700000000,?)").bind(ownerId).run();
  }
  const origin='https://notepad.test';
  class Session {
    constructor(owner) {this.cookies=new Map(owner?[['notepad_owner',owner]]:[]); }
    async call(path, method='GET',data,expected=200,extra={}) {
      const resp=await miniflare.dispatchFetch(origin+'/api'+path,{
        method,headers:{cookie:[...this.cookies].map(([k,v])=>k+'='+v).join('; '),
          'content-type':'application/json','x-csrf-token':this.csrf??'',origin,...extra},
        body: data===undefined ? undefined : JSON.stringify(data)});
      const obj=await resp.json();
      assert.equal(resp.status,expected,method+' '+path+' '+JSON.stringify(obj));
      for(const h of resp.headers.getSetCookie()) {
        const [k,v]=h.split(';')[0].split('=');
        this.cookies.set(k,v);
        assert.match(h,/HttpOnly; SameSite=Strict; Path=\/; Secure/);
      }
      if(obj.csrf)this.csrf=obj.csrf;
      return obj;
    }
  }
  const a=new Session('a'.repeat(64)), b=new Session(), admin=new Session();
  await a.call('/session'); await b.call('/session'); await admin.call('/session');
  const old=(await a.call('/channels')).find(v=>v.id==='imported');
  assert(old.locked&&!old.accessible&&old.can_delete);
  await a.call('/channels/imported/notes','GET',undefined,403);
  await a.call('/channels/imported/unlock','POST',{password:'incorrect'},401);
  await a.call('/channels/imported/unlock','POST',{password:'fixture-channel-pass'});
  await b.call('/channels/imported/unlock','POST',{password:'fixture-channel-pass'});
  const prior=(await a.call('/channels/imported/notes'))[0];
  assert.equal(prior.body,'Synthetic original'); assert.equal(prior.can_delete,true);
  assert.equal((await b.call('/channels/imported/notes'))[0].can_delete,false);
  await b.call('/notes/fixture','DELETE',{},403);
  await a.call('/notes/fixture','PUT',{version:prior.version,title:'Saved title',body:'Edited on first device'});
  const updated=(await b.call('/channels/imported/notes'))[0];
  assert.equal(updated.body,'Edited on first device');
  await b.call('/notes/fixture','PUT',{version:prior.version,title:'Stale',body:'Stale'},409);
  await a.call('/channels','POST',{name:'cross site'},403,{origin:'https://elsewhere.test'});
  await a.call('/channels','POST',{name:'bad token'},403,{'x-csrf-token':'wrong'});
  await admin.call('/login','POST',{password:'a synthetic admin pass'});
  assert.equal((await admin.call('/session')).admin,true);
  await admin.call('/channels/imported','PUT',{name:'Renamed',password:'new fixture password'});
  await a.call('/channels/imported/notes','GET',undefined,403);
  await a.call('/channels/imported/unlock','POST',{password:'new fixture password'});
  const newCh=await a.call('/channels','POST',{name:'New channel',password:'new fixture channel'},201);
  const created=await a.call('/channels/'+newCh.id+'/notes','POST',{body:'Fresh note'},201);
  await a.call('/notes/'+created.id,'DELETE',{});
  await a.call('/channels/'+newCh.id,'DELETE',{});
  const adminCookie=admin.cookies.get('session');
  await admin.call('/logout','POST',{});
  const replay=new Session();replay.cookies.set('session',adminCookie);
  assert.equal((await replay.call('/session')).admin,false);
  await admin.call('/login','POST',{password:'a synthetic admin pass'});
  await admin.call('/channels/imported','DELETE',{});
  assert.equal((await db.prepare("SELECT count(*) AS n FROM notes WHERE channel='imported'").first()).n,0);
  console.log('PASS: D1 note import, existing passwords and owner cookie, cross-device edits and stale conflicts, channel guards, CSRF/origin, password rotation, deletion and session logout');
} finally { await miniflare.dispose(); }
