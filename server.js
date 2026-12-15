'use strict';
const http=require('node:http'), fs=require('node:fs'), path=require('node:path'), crypto=require('node:crypto');
const nameAllowed=require('./name-policy');
const port=Number(process.env.PORT||8080), host=process.env.HOST||'127.0.0.1';
const dir=process.env.DATA_DIR||path.join(__dirname,'data');fs.mkdirSync(dir,{recursive:true,mode:0o700});
const dbfile=path.join(dir,'studio.json');
const secretfile=path.join(dir,'ip-secret');if(!fs.existsSync(secretfile))fs.writeFileSync(secretfile,crypto.randomBytes(32),{mode:0o600});const secret=fs.readFileSync(secretfile);
let db=fs.existsSync(dbfile)?JSON.parse(fs.readFileSync(dbfile,'utf8')):{accounts:{},bans:[]};
db.remembered??={};
function save(){fs.writeFileSync(dbfile+'.tmp',JSON.stringify(db),{mode:0o600});fs.renameSync(dbfile+'.tmp',dbfile)}
const dev=process.env.ADMIN_PASSWORD;if(!dev||dev.length<12){console.error('ADMIN_PASSWORD muss mindestens 12 Zeichen haben.');process.exit(1)}
const adminAuth=hash(dev);const sessions=new Map(), limits=new Map();const lifetime=86400000*7;const fail=(msg,status=400)=>{throw Object.assign(Error(msg),{status})};
function hash(password){const salt=crypto.randomBytes(16).toString('hex');return {salt,hash:crypto.pbkdf2Sync(password,Buffer.from(salt,'hex'),600000,32,'sha256').toString('hex')}}
function valid(p,a){if(typeof p!=='string'||p.length>256||!a)return false;return crypto.timingSafeEqual(Buffer.from(a.hash,'hex'),crypto.pbkdf2Sync(p,Buffer.from(a.salt,'hex'),600000,32,'sha256'))}
const canonical=n=>String(n||'').trim().normalize('NFC').toLowerCase();const find=n=>Object.values(db.accounts).find(a=>canonical(a.name)===canonical(n));
function nameCheck(n){if(!nameAllowed(n))fail('Dieser Benutzername ist nicht erlaubt.');if(typeof n!=='string'||n.length>40||!/[\p{L}\p{N}]/u.test(n)||!/^[-\p{L}\p{M}\p{N} ._'’]+$/u.test(n))fail('Ungültiger Benutzername.');return n.trim().normalize('NFC')}
function passwordCheck(p){if(typeof p!=='string'||p.length<8||p.length>256)fail('Passwort: 8–256 Zeichen.');return p}
function ip(req){let a=req.socket.remoteAddress||'';if(process.env.TRUST_ONE_PROXY==='1'){const f=String(req.headers['x-forwarded-for']||'').split(',').map(s=>s.trim()).filter(Boolean);if(f.length&&require('node:net').isIP(f.at(-1)))a=f.at(-1)}return crypto.createHmac('sha256',secret).update(a.replace(/^::ffff:/,'')).digest('hex')}
const ipBanned=i=>db.bans.includes(i);const restricted=a=>!a||a.banned||Number(a.lockUntil)>Date.now();
function rate(key,max=12){const t=Date.now();let a=limits.get(key);if(!a||t-a.t>60000){a={t,n:0};limits.set(key,a)}if(++a.n>max)fail('Zu viele Versuche. Bitte später erneut versuchen.',429)}
function cookie(res,id,remember=false){res.setHeader('Set-Cookie','els_session='+id+'; Path=/; HttpOnly; SameSite=Strict'+(process.env.SECURE_COOKIE==='1'?'; Secure':'')+(remember?'; Max-Age=604800':''))}
const tokenKey=id=>crypto.createHash('sha256').update(id).digest('hex');
function forget(id){if(!id)return false;sessions.delete(id);const k=tokenKey(id);if(Object.hasOwn(db.remembered,k)){delete db.remembered[k];return true}return false}
function getSession(id){if(!id)return null;let s=sessions.get(id);if(!s){const stored=db.remembered[tokenKey(id)];if(stored&&db.accounts[stored.accountId]){s={...stored,remember:true,adminUntil:0};sessions.set(id,s)}}if(s&&s.expiry<=Date.now()){if(forget(id))save();return null}return s||null}
function fresh(res,old,accountId,remember=false,adminUntil=0){const removed=forget(old);const id=crypto.randomBytes(32).toString('hex'),expiry=Date.now()+lifetime,keep=!!remember&&!!accountId;sessions.set(id,{accountId,adminUntil,expiry,remember:keep});if(keep)db.remembered[tokenKey(id)]={accountId,expiry};if(removed||keep)save();cookie(res,id,keep);return id}
function publicProfile(a,own){const o={name:a.name,earned:a.earned||[]};for(const k of ['rankOverride','rankHidden','banned','lockUntil'])if(k in a)o[k]=a[k];if(own){o.auth=true;for(const k of ['lexTrainer','customTasks'])if(k in a)o[k]=a[k]}return o}
function json(res,value,status=200){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(value))}
async function body(req){let size=0,parts=[];for await(const c of req){size+=c.length;if(size>2_000_000)fail('Datei zu groß.',413);parts.push(c)}try{const b=JSON.parse(Buffer.concat(parts).toString());if(!b||Array.isArray(b)||typeof b!=='object')fail('Ungültige Daten.');return b}catch{fail('Ungültige Daten.')}}
function invalidate(a){for(const [id,s] of sessions)if(s.accountId===a.id)sessions.delete(id);for(const [k,s] of Object.entries(db.remembered))if(s.accountId===a.id)delete db.remembered[k]}
const staticFiles={'/':'index.html','/grammar':'grammar.html','/application':'application.html'};
const server=http.createServer(async(req,res)=>{try{
 const url=new URL(req.url,'http://localhost'), route=url.pathname, method=req.method, i=ip(req), token=String(req.headers.cookie||'').match(/(?:^|;\s*)els_session=([a-f0-9]{64})(?:;|$)/)?.[1];let session=getSession(token);const admin=!!session&&session.adminUntil>Date.now();let a=session?.accountId?db.accounts[session.accountId]:null;const active=()=>{if(ipBanned(i))fail('Diese IP-Adresse wurde gesperrt.',403);if(restricted(a))fail('Konto gesperrt oder nicht angemeldet.',403);return a};const needAdmin=()=>{if(!admin)fail('Developer-Anmeldung erforderlich.',403)};
 res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','SAMEORIGIN');
 if(route==='/health'&&method==='GET'){res.setHeader('Access-Control-Allow-Origin','*');return json(res,{app:'english-learning-studio',api:1})}
 if(staticFiles[route]&&method==='GET'){if(route!=='/')active();res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'});return res.end(fs.readFileSync(path.join(__dirname,'public',staticFiles[route])))}
 if(!route.startsWith('/api/'))fail('Nicht gefunden.',404);if(req.headers['x-studio-storage']!=='1')fail('Ungültige Anfrage.',403);if(method!=='GET'&&method!=='POST')fail('Methode nicht erlaubt.',405);
 const r=route.slice(5), b=method==='POST'?await body(req):{};if(method==='GET'){
 if(r==='status')return json(res,{name:!restricted(a)&&!ipBanned(i)?a.name:null,ipBanned:ipBanned(i)});
 if(r==='profiles')return json(res,Object.values(db.accounts).filter(v=>admin||(!ipBanned(i)&&((!v.rankHidden&&!restricted(v))||v.id===a?.id))).map(v=>publicProfile(v,v.id===a?.id&&!restricted(a)&&!ipBanned(i))));
 if(['state/grammar','state/application','state/german'].includes(r)){active();return json(res,{value:a.states?.[r.slice(6)]||null})}fail('Nicht gefunden.',404)}
 if(r==='admin/login'){rate('admin:'+i,6);if(!valid(b.password,adminAuth))fail('Falsches Developer-Passwort.',403);fresh(res,token,a?.id,!!session?.remember,Date.now()+15*60000);return json(res,{ok:true})}
 if(r==='admin/logout'){if(session)session.adminUntil=0;return json(res,{ok:true})}
 if(r==='logout'){if(forget(token))save();res.setHeader('Set-Cookie','els_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'+(process.env.SECURE_COOKIE==='1'?'; Secure':''));return json(res,{ok:true})}
 if(r==='login'||r==='register'){if(ipBanned(i))fail('Diese IP-Adresse wurde gesperrt.',403);rate('auth:'+i,12);const n=nameCheck(b.name);let x=find(n);if(r==='register'){if(x)fail('Benutzername bereits vergeben.');passwordCheck(b.password);x={id:crypto.randomUUID(),name:n,auth:hash(b.password),earned:[],lastIp:i};db.accounts[x.id]=x}else{if(!x||!valid(b.password,x.auth))fail('Benutzername oder Passwort falsch.',403);if(restricted(x))fail('Dieses Konto wurde gesperrt.',403);x.lastIp=i}save();fresh(res,token,x.id,!!b.remember);return json(res,{name:x.name})}
 if(r.startsWith('admin/')){needAdmin();const x=find(b.name);if(!x)fail('Konto nicht gefunden.',404);
 if(r==='admin/ip'){if(!x.lastIp)fail('Keine IP für dieses Konto bekannt.');if(b.locked===true){if(!ipBanned(x.lastIp))db.bans.push(x.lastIp)}else if(b.locked===false)db.bans=db.bans.filter(v=>v!==x.lastIp);else fail('Ungültige Aktion.');save();return json(res,{ok:true})}
 if(r==='admin/rank'){if(b.value===null)delete x.rankOverride;else if(typeof b.value==='string'&&/^(∞|\d{1,100})$/.test(b.value))x.rankOverride=b.value;else fail('Ungültige Punkte.')}
 else if(r==='admin/moderate'){switch(b.action){case 'kick':x.rankHidden=true;break;case 'restore':delete x.rankHidden;break;case 'ban':x.banned=true;break;case 'unban':delete x.banned;break;case 'lock':if(!Number.isSafeInteger(b.until)||b.until<=Date.now())fail('Ungültige Sperrdauer.');x.lockUntil=b.until;break;case 'revoke':delete x.lockUntil;break;default:fail('Ungültige Aktion.')}}
 else if(r==='admin/delete'){delete db.accounts[x.id];invalidate(x)}else fail('Nicht gefunden.',404);save();return json(res,{ok:true})}
 active();
 if(r==='progress'){if(!Array.isArray(b.earned)||b.earned.length>75)fail('Ungültige Punkte.');const allowed=id=>typeof id==='string'&&(/^g(?:[0-9]|[12][0-9]|3[0-4])$/.test(id)||/^a[0-3]-\d+$/.test(id)&&Number(id.split('-')[1])<[10,11,6,13][Number(id[1])]);a.earned=[...new Set(b.earned.filter(allowed))];for(const k of ['lexTrainer','customTasks'])if(b[k]&&typeof b[k]==='object')a[k]=b[k];save();return json(res,{ok:true})}
 if(['state/grammar','state/application','state/german'].includes(r)){if(typeof b.value!=='string'||b.value.length>1_000_000)fail('Ungültiger Spielstand.');try{JSON.parse(b.value)}catch{fail('Ungültiger Spielstand.')}a.states??={};a.states[r.slice(6)]=b.value;save();return json(res,{ok:true})}
 if(r==='account/edit'||r==='account/delete'){rate('edit:'+i,10);if(!valid(r==='account/edit'?b.current:b.password,a.auth))fail('Aktuelles Passwort ist falsch.',403);if(r==='account/delete'){delete db.accounts[a.id];invalidate(a);save();return json(res,{ok:true})}if(b.kind==='name'){const n=nameCheck(b.newName);if(find(n)&&find(n)!==a)fail('Benutzername bereits vergeben.');a.name=n}else if(b.kind==='password'){a.auth=hash(passwordCheck(b.password));invalidate(a);fresh(res,token,a.id,!!session?.remember)}else fail('Ungültige Aktion.');save();return json(res,{name:a.name})}
 fail('Nicht gefunden.',404)
 }catch(e){if(!e.status)console.error(e);if(!res.headersSent)json(res,{error:e.status?e.message:'Interner Serverfehler.'},e.status||500);else res.end()}});
setInterval(()=>{const t=Date.now();for(const [k,v] of sessions)if(v.expiry<t)sessions.delete(k);let dirty=false;for(const [k,v] of Object.entries(db.remembered))if(v.expiry<=t||!db.accounts[v.accountId]){delete db.remembered[k];dirty=true}if(dirty)save();for(const [k,v] of limits)if(t-v.t>60000)limits.delete(k)},60000).unref();
server.listen(port,host,()=>console.log('Learning Studio 5.18: http://'+host+':'+port));
