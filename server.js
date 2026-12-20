'use strict';
const http=require('node:http'), fs=require('node:fs'), path=require('node:path'), crypto=require('node:crypto');
const nameAllowed=require('./name-policy');
const port=Number(process.env.PORT||8080), host=process.env.HOST||'127.0.0.1';
// Production never falls back to disposable local storage.
const rendered=!!(process.env.RENDER||process.env.RENDER_EXTERNAL_HOSTNAME);
const databaseUrl=process.env.DATABASE_URL;
if(rendered&&!databaseUrl){console.error('DATABASE_URL fehlt. Der Server startet nicht mit flüchtigem Speicher.');process.exit(1)}
const secureCookie=rendered||process.env.SECURE_COOKIE==='1';
const dir=process.env.DATA_DIR||path.join(__dirname,'data');
const dbfile=path.join(dir,'studio.json'),secretfile=path.join(dir,'ip-secret');
let db,secret,localState,pool=null;
function seedState(){
 const d=fs.existsSync(dbfile)?JSON.parse(fs.readFileSync(dbfile,'utf8')):{accounts:{},bans:[]};
 if(!d.ipSecret)d.ipSecret=fs.existsSync(secretfile)?fs.readFileSync(secretfile).toString('hex'):crypto.randomBytes(32).toString('hex');
 return normalizeState(d);
}
function normalizeState(d){
 if(!d||!d.accounts||typeof d.accounts!=='object'||Array.isArray(d.accounts)||!Array.isArray(d.bans)||!/^[a-f0-9]{64}$/.test(d.ipSecret||''))throw Error('Ungültiger Datenspeicher');
 d.sessions??={};
 if(typeof d.sessions!=='object'||Array.isArray(d.sessions))throw Error('Ungültiger Sitzungsspeicher');
 d.gwConfig??={assignments:[],updatedAt:0};
 if(!d.gwConfig||!Array.isArray(d.gwConfig.assignments))throw Error('Ungültige GW-Konfiguration');
 d.gwConfig.assignments=d.gwConfig.assignments.filter(x=>x&&typeof x==='object'&&typeof x.id==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(x.date)&&['0','1','2','all','cum1','cum2'].includes(String(x.round))&&typeof x.enabled==='boolean'&&Array.isArray(x.accountIds)).map(x=>({...x,round:String(x.round),accountIds:[...new Set(x.accountIds.filter(v=>typeof v==='string'))],updatedAt:Number(x.updatedAt)||0}));
 if(d.remembered){for(const [k,v] of Object.entries(d.remembered))if(v.accountId&&d.accounts[v.accountId])d.sessions[k]??={...v,remember:true,adminUntil:0};delete d.remembered}
 return d;
}
function pruneSessions(d){const t=Date.now();for(const [k,v] of Object.entries(d.sessions))if(!v||v.expiry<=t||(v.accountId&&!d.accounts[v.accountId]))delete d.sessions[k]}
function setState(d){db=normalizeState(d);secret=Buffer.from(db.ipSecret,'hex');pruneSessions(db)}
function saveLocal(d){fs.mkdirSync(dir,{recursive:true,mode:0o700});fs.writeFileSync(dbfile+'.tmp',JSON.stringify(d),{mode:0o600});fs.renameSync(dbfile+'.tmp',dbfile)}
// A successful response is released only after the enclosing transaction commits.
function save(){}
async function initializeStorage(){
 if(!databaseUrl){localState=seedState();saveLocal(localState);return}
 const {Pool}=require('pg');
 const url=new URL(databaseUrl);
 if(!['postgresql:','postgres:'].includes(url.protocol))throw Error('DATABASE_URL muss eine PostgreSQL-Verbindung sein.');
 for(const k of ['sslmode','sslcert','sslkey','sslrootcert','uselibpqcompat'])url.searchParams.delete(k);
 pool=new Pool({connectionString:url.toString(),ssl:{rejectUnauthorized:true},enableChannelBinding:true,max:2,idleTimeoutMillis:10000,connectionTimeoutMillis:15000});
 pool.on('error',()=>console.error('PostgreSQL-Verbindung unterbrochen.'));
 await pool.query('CREATE TABLE IF NOT EXISTS learning_studio_state (id integer PRIMARY KEY CHECK (id = 1), payload jsonb NOT NULL)');
 const initial=seedState();
 await pool.query('INSERT INTO learning_studio_state (id,payload) VALUES (1,$1::jsonb) ON CONFLICT (id) DO NOTHING',[JSON.stringify(initial)]);
 const result=await pool.query('SELECT payload FROM learning_studio_state WHERE id=1');
 if(result.rows.length!==1)throw Error('Datenspeicher fehlt.');
 normalizeState(result.rows[0].payload);
}
const dev=process.env.ADMIN_PASSWORD;if(!dev||dev.length<12){console.error('ADMIN_PASSWORD muss mindestens 12 Zeichen haben.');process.exit(1)}
const adminAuth=hash(dev);const limits=new Map();const lifetime=86400000*7;const fail=(msg,status=400)=>{throw Object.assign(Error(msg),{status})};
function hash(password){const salt=crypto.randomBytes(16).toString('hex');return {salt,hash:crypto.pbkdf2Sync(password,Buffer.from(salt,'hex'),600000,32,'sha256').toString('hex')}}
function valid(p,a){if(typeof p!=='string'||p.length>256||!a)return false;return crypto.timingSafeEqual(Buffer.from(a.hash,'hex'),crypto.pbkdf2Sync(p,Buffer.from(a.salt,'hex'),600000,32,'sha256'))}
const canonical=n=>String(n||'').trim().normalize('NFC').toLowerCase();const find=n=>Object.values(db.accounts).find(a=>canonical(a.name)===canonical(n));
const gwRounds=new Set(['0','1','2','all','cum1','cum2']);
const gwDate=/^\d{4}-\d{2}-\d{2}$/;
function gwConfigFor(a){
 const byDate=new Map();
 for(const x of db.gwConfig.assignments){if(x.accountIds.length&&(!a||!x.accountIds.includes(a.id)))continue;const old=byDate.get(x.date+'|'+x.round);if(!old||x.updatedAt>=old.updatedAt)byDate.set(x.date+'|'+x.round,x)}
 return [...byDate.values()].sort((x,y)=>x.date.localeCompare(y.date)||x.round.localeCompare(y.round)).map(x=>({date:x.date,round:x.round,enabled:x.enabled,updatedAt:x.updatedAt}));
}
function gwAdminConfig(){return db.gwConfig.assignments.slice().sort((a,b)=>b.updatedAt-a.updatedAt).map(x=>({...x,userNames:x.accountIds.map(id=>db.accounts[id]?.name).filter(Boolean)}));}
function gwAssignmentBody(b){
 if(!gwDate.test(String(b.date||''))||Number.isNaN(Date.parse(String(b.date)+'T00:00:00Z')))fail('Ungültiges GW-Datum.');
 const round=String(b.round||'');if(!gwRounds.has(round))fail('Ungültige GW-Runde.');if(typeof b.enabled!=='boolean')fail('Freigabe muss true oder false sein.');
 const names=Array.isArray(b.users)?b.users.filter(v=>typeof v==='string').slice(0,200):[];const accountIds=[];
 for(const name of names){const x=find(name);if(!x)fail('Konto nicht gefunden: '+name);if(!accountIds.includes(x.id))accountIds.push(x.id)}
 return {date:String(b.date),round,enabled:b.enabled,accountIds};
}
function nameCheck(n){if(!nameAllowed(n))fail('Dieser Benutzername ist nicht erlaubt.');if(typeof n!=='string'||n.length>40||!/[\p{L}\p{N}]/u.test(n)||!/^[-\p{L}\p{M}\p{N} ._'’]+$/u.test(n))fail('Ungültiger Benutzername.');return n.trim().normalize('NFC')}
function passwordCheck(p){if(typeof p!=='string'||p.length<8||p.length>256)fail('Passwort: 8–256 Zeichen.');return p}
function ip(req){let a=req.socket.remoteAddress||'';if(process.env.TRUST_ONE_PROXY==='1'){const f=String(req.headers['x-forwarded-for']||'').split(',').map(s=>s.trim()).filter(Boolean);if(f.length&&require('node:net').isIP(f.at(-1)))a=f.at(-1)}return crypto.createHmac('sha256',secret).update(a.replace(/^::ffff:/,'')).digest('hex')}
const ipBanned=i=>db.bans.includes(i);const restricted=a=>!a||a.banned||Number(a.lockUntil)>Date.now();
function rate(key,max=12){const t=Date.now();let a=limits.get(key);if(!a||t-a.t>60000){a={t,n:0};limits.set(key,a)}if(++a.n>max)fail('Zu viele Versuche. Bitte später erneut versuchen.',429)}
function cookie(res,id,remember=false){res.setHeader('Set-Cookie','els_session='+id+'; Path=/; HttpOnly; SameSite=Strict'+(secureCookie?'; Secure':'')+(remember?'; Max-Age=604800':''))}
const tokenKey=id=>crypto.createHash('sha256').update(id).digest('hex');
function forget(id){if(!id)return false;const k=tokenKey(id);if(Object.hasOwn(db.sessions,k)){delete db.sessions[k];return true}return false}
function getSession(id){if(!id)return null;const k=tokenKey(id);if(!Object.hasOwn(db.sessions,k))return null;const x=db.sessions[k];if(x.expiry<=Date.now()){delete db.sessions[k];return null}return x}
function fresh(res,old,accountId,remember=false,adminUntil=0){forget(old);const id=crypto.randomBytes(32).toString('hex'),expiry=Date.now()+lifetime,keep=!!remember&&!!accountId;db.sessions[tokenKey(id)]={accountId,adminUntil,expiry,remember:keep};cookie(res,id,keep);return id}
function publicProfile(a,own){const o={name:a.name,earned:a.earned||[]};for(const k of ['rankOverride','rankHidden','banned','lockUntil'])if(k in a)o[k]=a[k];if(own){o.auth=true;for(const k of ['lexTrainer','customTasks'])if(k in a)o[k]=a[k]}return o}
function reply(res,status,headers,payload){if(res.studioDeferred){res.studioReply={status,headers,payload};return}res.writeHead(status,headers);res.end(payload)}
function json(res,value,status=200){return reply(res,status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'},JSON.stringify(value))}
async function body(req){let size=0,parts=[];for await(const c of req){size+=c.length;if(size>2_000_000)fail('Datei zu groß.',413);parts.push(c)}try{const b=JSON.parse(Buffer.concat(parts).toString());if(!b||Array.isArray(b)||typeof b!=='object')fail('Ungültige Daten.');return b}catch{fail('Ungültige Daten.')}}
function invalidate(a){for(const [k,s] of Object.entries(db.sessions))if(s.accountId===a.id)delete db.sessions[k]}
const staticFiles={'/':'index.html','/grammar':'grammar.html','/application':'application.html'};
async function handle(req,res,b){try{
 const url=new URL(req.url,'http://localhost'), route=url.pathname, method=req.method, i=ip(req), token=String(req.headers.cookie||'').match(/(?:^|;\s*)els_session=([a-f0-9]{64})(?:;|$)/)?.[1];let session=getSession(token);const admin=!!session&&session.adminUntil>Date.now();let a=session?.accountId?db.accounts[session.accountId]:null;const active=()=>{if(ipBanned(i))fail('Diese IP-Adresse wurde gesperrt.',403);if(restricted(a))fail('Konto gesperrt oder nicht angemeldet.',403);return a};const needAdmin=()=>{if(!admin)fail('Developer-Anmeldung erforderlich.',403)};
 res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','SAMEORIGIN');
 if(route==='/health'&&method==='GET'){res.setHeader('Access-Control-Allow-Origin','*');return json(res,{app:'english-learning-studio',api:1})}
 if(staticFiles[route]&&method==='GET'){if(route!=='/')active();return reply(res,200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'},fs.readFileSync(path.join(__dirname,'public',staticFiles[route])))}
 if(!route.startsWith('/api/'))fail('Nicht gefunden.',404);if(req.headers['x-studio-storage']!=='1')fail('Ungültige Anfrage.',403);if(method!=='GET'&&method!=='POST')fail('Methode nicht erlaubt.',405);
 const r=route.slice(5);if(method==='GET'){
 if(r==='status')return json(res,{name:!restricted(a)&&!ipBanned(i)?a.name:null,ipBanned:ipBanned(i)});
 if(r==='profiles')return json(res,Object.values(db.accounts).filter(v=>admin||(!ipBanned(i)&&((!v.rankHidden&&!restricted(v))||v.id===a?.id))).map(v=>publicProfile(v,v.id===a?.id&&!restricted(a)&&!ipBanned(i))));
 if(r==='gw/config'){active();return json(res,{rules:gwConfigFor(a),version:1})}
 if(r==='admin/gw'){needAdmin();return json(res,{assignments:gwAdminConfig(),users:Object.values(db.accounts).map(v=>({name:v.name,id:v.id})).sort((x,y)=>x.name.localeCompare(y.name))})}
 if(['state/grammar','state/application','state/german','state/gw'].includes(r)){active();return json(res,{value:a.states?.[r.slice(6)]||null})}fail('Nicht gefunden.',404)}
 if(r==='admin/login'){rate('admin:'+i,6);if(!valid(b.password,adminAuth))fail('Falsches Developer-Passwort.',403);fresh(res,token,a?.id,!!session?.remember,Date.now()+15*60000);return json(res,{ok:true})}
 if(r==='admin/logout'){if(session)session.adminUntil=0;return json(res,{ok:true})}
 if(r==='logout'){if(forget(token))save();res.setHeader('Set-Cookie','els_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'+(secureCookie?'; Secure':''));return json(res,{ok:true})}
 if(r==='login'||r==='register'){if(ipBanned(i))fail('Diese IP-Adresse wurde gesperrt.',403);rate('auth:'+i,12);const n=nameCheck(b.name);let x=find(n);if(r==='register'){if(x)fail('Benutzername bereits vergeben.');passwordCheck(b.password);x={id:crypto.randomUUID(),name:n,auth:hash(b.password),earned:[],lastIp:i};db.accounts[x.id]=x}else{if(!x||!valid(b.password,x.auth))fail('Benutzername oder Passwort falsch.',403);if(restricted(x))fail('Dieses Konto wurde gesperrt.',403);x.lastIp=i}save();fresh(res,token,x.id,!!b.remember);return json(res,{name:x.name})}
 if(r==='admin/gw'){needAdmin();const action=String(b.action||'set');if(action==='delete'){const id=String(b.id||'');const before=db.gwConfig.assignments.length;db.gwConfig.assignments=db.gwConfig.assignments.filter(x=>x.id!==id);if(before===db.gwConfig.assignments.length)fail('GW-Regel nicht gefunden.',404);db.gwConfig.updatedAt=Date.now();save();return json(res,{ok:true})}if(action!=='set')fail('Ungültige GW-Aktion.');const spec=gwAssignmentBody(b);const id=crypto.randomUUID();db.gwConfig.assignments=db.gwConfig.assignments.filter(x=>!(x.date===spec.date&&x.round===spec.round&&JSON.stringify(x.accountIds)===JSON.stringify(spec.accountIds)));db.gwConfig.assignments.push({id,...spec,updatedAt:Date.now()});db.gwConfig.updatedAt=Date.now();save();return json(res,{ok:true,id})}
 if(r.startsWith('admin/')){needAdmin();const x=find(b.name);if(!x)fail('Konto nicht gefunden.',404);
 if(r==='admin/ip'){if(!x.lastIp)fail('Keine IP für dieses Konto bekannt.');if(b.locked===true){if(!ipBanned(x.lastIp))db.bans.push(x.lastIp)}else if(b.locked===false)db.bans=db.bans.filter(v=>v!==x.lastIp);else fail('Ungültige Aktion.');save();return json(res,{ok:true})}
 if(r==='admin/rank'){if(b.value===null)delete x.rankOverride;else if(typeof b.value==='string'&&/^(∞|\d{1,100})$/.test(b.value))x.rankOverride=b.value;else fail('Ungültige Punkte.')}
 else if(r==='admin/moderate'){switch(b.action){case 'kick':x.rankHidden=true;break;case 'restore':delete x.rankHidden;break;case 'ban':x.banned=true;break;case 'unban':delete x.banned;break;case 'lock':if(!Number.isSafeInteger(b.until)||b.until<=Date.now())fail('Ungültige Sperrdauer.');x.lockUntil=b.until;break;case 'revoke':delete x.lockUntil;break;default:fail('Ungültige Aktion.')}}
 else if(r==='admin/delete'){delete db.accounts[x.id];invalidate(x)}else fail('Nicht gefunden.',404);save();return json(res,{ok:true})}
 active();
 if(r==='progress'){if(!Array.isArray(b.earned)||b.earned.length>75)fail('Ungültige Punkte.');const allowed=id=>typeof id==='string'&&(/^g(?:[0-9]|[12][0-9]|3[0-4])$/.test(id)||/^a[0-3]-\d+$/.test(id)&&Number(id.split('-')[1])<[10,11,6,13][Number(id[1])]);a.earned=[...new Set(b.earned.filter(allowed))];for(const k of ['lexTrainer','customTasks'])if(b[k]&&typeof b[k]==='object')a[k]=b[k];save();return json(res,{ok:true})}
 if(['state/grammar','state/application','state/german','state/gw'].includes(r)){if(typeof b.value!=='string'||b.value.length>1_000_000)fail('Ungültiger Spielstand.');try{JSON.parse(b.value)}catch{fail('Ungültiger Spielstand.')}a.states??={};a.states[r.slice(6)]=b.value;save();return json(res,{ok:true})}
 if(r==='account/edit'||r==='account/delete'){rate('edit:'+i,10);if(!valid(r==='account/edit'?b.current:b.password,a.auth))fail('Aktuelles Passwort ist falsch.',403);if(r==='account/delete'){delete db.accounts[a.id];invalidate(a);save();return json(res,{ok:true})}if(b.kind==='name'){const n=nameCheck(b.newName);if(find(n)&&find(n)!==a)fail('Benutzername bereits vergeben.');a.name=n}else if(b.kind==='password'){a.auth=hash(passwordCheck(b.password));invalidate(a);fresh(res,token,a.id,!!session?.remember)}else fail('Ungültige Aktion.');save();return json(res,{name:a.name})}
 fail('Nicht gefunden.',404)
 }catch(e){if(!e.status)console.error('Interner Anfragefehler.');return json(res,{error:e.status?e.message:'Interner Serverfehler.'},e.status||500)}}
let pending=Promise.resolve(),queued=0;
function serial(work){const run=pending.then(work);pending=run.catch(()=>{});return run}
async function withStorage(req,res,b){
 res.studioDeferred=true;let client=null,before;
 try{
  if(pool){
   client=await pool.connect();await client.query('BEGIN');
   await client.query("SET LOCAL statement_timeout = '15s'");
   const result=await client.query('SELECT payload FROM learning_studio_state WHERE id=1 FOR UPDATE');
   if(result.rows.length!==1)throw Error('Datenspeicher fehlt');
   before=JSON.stringify(result.rows[0].payload);setState(result.rows[0].payload);
  }else{before=JSON.stringify(localState);setState(JSON.parse(before))}
  await handle(req,res,b);
  const out=res.studioReply;if(!out)throw Error('Fehlende Antwort');
  if(out.status>=400){if(client)await client.query('ROLLBACK');res.removeHeader('Set-Cookie')}
  else{
   const next=JSON.stringify(db);
   if(client){if(next!==before){const r=await client.query('UPDATE learning_studio_state SET payload=$1::jsonb WHERE id=1',[next]);if(r.rowCount!==1)throw Error('Datenspeicher fehlt')}await client.query('COMMIT')}
   else if(next!==before){saveLocal(db);localState=db}
  }
  res.studioDeferred=false;return reply(res,out.status,out.headers,out.payload);
 }catch(e){
  if(client)try{await client.query('ROLLBACK')}catch{}
  console.error('Datenbank-Anfrage fehlgeschlagen; keine erfolgreiche Speicherung bestätigt.');
  res.studioDeferred=false;res.removeHeader('Set-Cookie');
  if(!res.headersSent)return json(res,{error:'Datenspeicher derzeit nicht erreichbar. Bitte erneut versuchen.'},503);
  res.end();
 }finally{if(client)client.release();db=undefined;secret=undefined}
}
const server=http.createServer(async(req,res)=>{
 try{
  const route=new URL(req.url,'http://localhost').pathname;
  res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','SAMEORIGIN');
  if(route==='/health'&&req.method==='GET'){res.setHeader('Access-Control-Allow-Origin','*');return json(res,{app:'english-learning-studio',api:1,version:'5.37',storage:pool?'postgres':'local'})}
  if(route==='/'&&req.method==='GET')return reply(res,200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'},fs.readFileSync(path.join(__dirname,'public',staticFiles[route])));
  if(!route.startsWith('/api/')&&!Object.hasOwn(staticFiles,route))fail('Nicht gefunden.',404);
  if(route.startsWith('/api/')&&req.headers['x-studio-storage']!=='1')fail('Ungültige Anfrage.',403);
  if(!['GET','POST'].includes(req.method))fail('Methode nicht erlaubt.',405);
  const b=req.method==='POST'?await body(req):{};
  if(queued>=100)fail('Server ausgelastet. Bitte erneut versuchen.',503);
  queued++;try{await serial(()=>withStorage(req,res,b))}finally{queued--}
 }catch(e){if(!res.headersSent)json(res,{error:e.status?e.message:'Interner Serverfehler.'},e.status||500);else res.end()}
});
server.requestTimeout=30000;
setInterval(()=>{const t=Date.now();for(const [k,v] of limits)if(t-v.t>60000)limits.delete(k)},60000).unref();
initializeStorage().then(()=>server.listen(port,host,()=>console.log('Learning Studio 5.37: http://'+host+':'+port+' · '+(pool?'PostgreSQL':'lokaler Test')))).catch(()=>{console.error('Datenspeicher konnte nicht initialisiert werden. DATABASE_URL und Verbindung prüfen.');process.exit(1)});

