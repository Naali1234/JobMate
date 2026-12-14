// JobMate backend (Cloudflare Worker + D1). Secrets: ADMIN_PIN. Binding: DB.
const J=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:{'content-type':'application/json','cache-control':'no-store'}});
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const rnd=n=>hex(crypto.getRandomValues(new Uint8Array(n)));
const te=new TextEncoder();
const today=(o=0)=>new Date(Date.now()-o*864e5).toISOString().slice(0,10);
const week=()=>{const d=new Date(),j=new Date(Date.UTC(d.getUTCFullYear(),0,1));return d.getUTCFullYear()+'-W'+Math.ceil(((d-j)/864e5+j.getUTCDay()+1)/7)};
async function hashPin(pin,salt){const k=await crypto.subtle.importKey('raw',te.encode(pin),'PBKDF2',false,['deriveBits']);return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:te.encode(salt),iterations:100000},k,256))}
let ready;
const init=env=>ready||(ready=(async()=>{await env.DB.batch([
 env.DB.prepare('CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,phone TEXT,role TEXT,exp INTEGER)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS attempts(k TEXT,ts INTEGER)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT,post_id TEXT,thread TEXT,sender TEXT,recipient TEXT,body TEXT,ts INTEGER,seen INTEGER NOT NULL DEFAULT 0)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT)')]);for(const c of ['email TEXT','contact_via TEXT']){try{await env.DB.prepare('ALTER TABLE posts ADD COLUMN '+c).run()}catch(e){}}})());
const blocked=async(env,k)=>(await env.DB.prepare('SELECT COUNT(*) n FROM attempts WHERE k=?1 AND ts>?2').bind(k,Date.now()-9e5).first()).n>=8;
const fail=(env,k)=>env.DB.prepare('INSERT INTO attempts VALUES(?1,?2)').bind(k,Date.now()).run();
const clear=(env,k)=>env.DB.prepare('DELETE FROM attempts WHERE k=?1').bind(k).run();
async function session(env,phone,role,hours){const t=rnd(24);await env.DB.batch([env.DB.prepare('DELETE FROM sessions WHERE exp<?1').bind(Date.now()),env.DB.prepare('INSERT INTO sessions VALUES(?1,?2,?3,?4)').bind(t,phone,role,Date.now()+hours*36e5)]);return t}
const who=async(req,env)=>{const t=(req.headers.get('authorization')||'').slice(7);return t?await env.DB.prepare('SELECT phone,role FROM sessions WHERE token=?1 AND exp>?2').bind(t,Date.now()).first():null};
const out=(r,priv)=>({id:r.id,t:r.type,pos:r.position,cat:r.category,name:r.name||'',exp:r.experience||'',qual:r.qualification,notice:r.notice||'',loc:r.location,sal:r.salary||'',desc:r.description,wa:r.whatsapp,country:r.country,d:r.post_date,c:r.color||0,plan:r.plan,status:r.status,email:r.email||'',via:r.contact_via||'whatsapp',...(priv?{owner:r.owner,paymentStatus:r.payment_status,paymentRef:r.payment_ref||''}:{})});
function clean(b,t){
 const s=(k,n)=>String(b[k]==null?'':b[k]).trim().slice(0,n);
 const o={position:s('pos',40),category:s('cat',40),qualification:s('qual',50),location:s('loc',40),description:s('desc',700),whatsapp:s('wa',24),country:s('country',60),country_code:s('countryCode',4),currency:s('currency',4),name:'',experience:'',notice:'',salary:''};
 if(t==='W'){o.name=s('name',40);o.experience=s('exp',20);o.notice=s('notice',20)}else o.salary=s('sal',30);
 const via=t==='H'&&['whatsapp','email','both'].includes(b.via)?b.via:'whatsapp';o.via=via;o.email=via==='whatsapp'?'':s('email',80);if(via==='email')o.whatsapp='';
 const need=t==='W'?['position','name','experience','qualification','notice','location','description','whatsapp']:['position','qualification','location','description'].concat(via!=='email'?['whatsapp']:[]);
 if(need.some(k=>!o[k]))return{error:'Please fill in all the required fields.'};
 if(o.description.split(/\s+/).length>60)return{error:'Description is over 60 words.'};
 if(via!=='whatsapp'&&!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(o.email))return{error:'Enter a valid email address.'};
 if(via!=='email'){const w=o.whatsapp.replace(/\D/g,'');if(w.length<6||w.length>16)return{error:'Enter a valid WhatsApp number.'}}
 return o}
const COLS='position=?1,category=?2,qualification=?3,location=?4,description=?5,whatsapp=?6,country=?7,country_code=?8,currency=?9,name=?10,experience=?11,notice=?12,salary=?13,email=?14,contact_via=?15';
const vals=o=>[o.position,o.category,o.qualification,o.location,o.description,o.whatsapp,o.country,o.country_code,o.currency,o.name,o.experience,o.notice,o.salary,o.email,o.via];
const regionName=c=>{try{return new Intl.DisplayNames(['en'],{type:'region'}).of(c)||c}catch(e){return c}};
async function api(req,env,p,m,ip){
 const cc=String((req.cf&&req.cf.country)||'').toUpperCase();
 if(p==='/api/country'&&m==='GET')return J({code:cc,name:/^[A-Z]{2}$/.test(cc)?regionName(cc):''});
 if(p==='/api/header'&&m==='GET'){const r=await env.DB.prepare("SELECT v FROM settings WHERE k='header'").first(),mm=r&&r.v.match(/^data:image\/jpeg;base64,(.+)$/);if(!mm)return new Response('',{status:404});const bin=atob(mm[1]),u=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)u[i]=bin.charCodeAt(i);return new Response(u,{headers:{'content-type':'image/jpeg','cache-control':'public, max-age=3600'}})}
 const b=(m==='POST'||m==='PUT')?await req.json().catch(()=>({})):{};
 const me=await who(req,env),adm=me&&me.role==='admin',usr=me&&me.role==='user';
 if(p==='/api/state'&&m==='GET'){
  const rows=(await env.DB.prepare('SELECT * FROM posts WHERE post_date>=?1 ORDER BY post_date DESC,created_at DESC LIMIT 600').bind(today(6)).all()).results;
  const posts=[];for(const r of rows){if(adm)posts.push(out(r,true));else if(r.country_code&&r.country_code===cc){if(usr&&r.owner===me.phone)posts.push(out(r,true));else if(r.status==='approved')posts.push(out(r,false))}}
  const pl=(await env.DB.prepare('SELECT * FROM plans').all()).results,links={};
  pl.forEach(x=>{if(x.payment_link)links[x.id]=x.payment_link});
  const hvr=await env.DB.prepare("SELECT v FROM settings WHERE k='header_v'").first();
  return J({posts,hv:hvr?hvr.v:'',plans:pl.map(x=>({id:x.id,type:x.type,name:x.name,price:x.price,free:!!x.is_free})),links})}
 if(p==='/api/login'&&m==='POST'){
  const phone=String(b.phone||'').replace(/\D/g,''),pin=String(b.pin||''),k='u:'+phone;
  if(phone.length<6||phone.length>16||!/^\d{4}$/.test(pin))return J({error:'Enter a valid mobile number and 4-digit PIN.'},400);
  if(await blocked(env,k))return J({error:'Too many wrong attempts. Try again in 15 minutes.'},429);
  const u=await env.DB.prepare('SELECT * FROM users WHERE phone=?1').bind(phone).first();
  if(u){if(await hashPin(pin,u.salt)!==u.pin_hash){await fail(env,k);return J({error:'Incorrect PIN for this number.'},401)}await clear(env,k)}
  else{const salt=rnd(8);await env.DB.prepare('INSERT INTO users(phone,pin_hash,salt) VALUES(?1,?2,?3)').bind(phone,await hashPin(pin,salt),salt).run()}
  return J({token:await session(env,phone,'user',168),phone})}
 if(p==='/api/admin/login'&&m==='POST'){
  if(!env.ADMIN_PIN)return J({error:'Admin PIN is not set yet.'},503);
  const k='a:'+ip;if(await blocked(env,k))return J({error:'Too many wrong attempts. Try again in 15 minutes.'},429);
  if(String(b.pin||'')!==String(env.ADMIN_PIN)){await fail(env,k);return J({error:'Wrong PIN.'},401)}
  await clear(env,k);return J({token:await session(env,'admin','admin',8)})}
 if(!me)return J({error:'Please log in again.'},401);
  if(p==='/api/messages'&&m==='GET'){
  if(!usr)return J({messages:[],unread:0});
  const rows=(await env.DB.prepare('SELECT m.id,m.post_id,m.thread,m.sender,m.recipient,m.body,m.ts,m.seen,p.position pos,p.owner powner FROM messages m LEFT JOIN posts p ON p.id=m.post_id WHERE m.sender=?1 OR m.recipient=?1 ORDER BY m.id DESC LIMIT 300').bind(me.phone).all()).results;
  return J({unread:rows.filter(r=>r.recipient===me.phone&&!r.seen).length,messages:rows.map(r=>({id:r.id,thread:r.thread,postId:r.post_id,pos:r.post_id==='admin'?'JobMate admin':(r.pos||''),asOwner:r.powner===me.phone,mine:r.sender===me.phone,body:r.body,ts:r.ts,seen:!!r.seen}))})}
 if(p==='/api/messages/read'&&m==='POST'){if(usr)await env.DB.prepare('UPDATE messages SET seen=1 WHERE thread=?1 AND recipient=?2').bind(String(b.thread||''),me.phone).run();return J({ok:true})}
 if(p==='/api/messages'&&m==='POST'){
  if(!usr)return J({error:'Please log in to send messages.'},401);
  const body=String(b.body||'').trim().slice(0,500);if(!body)return J({error:'Write a message first.'},400);
  const lim=async()=>(await env.DB.prepare('SELECT COUNT(*) n FROM messages WHERE sender=?1 AND ts>?2').bind(me.phone,Date.now()-36e5).first()).n>=20;
  if(b.postId!=='admin'){const pp=await env.DB.prepare('SELECT owner FROM posts WHERE id=?1').bind(String(b.postId||'')).first();if(pp&&pp.owner==='admin')b.postId='admin'}
  if(b.postId==='admin'){
   if(await lim())return J({error:'Too many messages. Please try again later.'},429);
   const ex=await env.DB.prepare("SELECT thread FROM messages WHERE post_id='admin' AND (sender=?1 OR recipient=?1) LIMIT 1").bind(me.phone).first(),thread=ex?ex.thread:rnd(6);
   await env.DB.prepare("INSERT INTO messages(post_id,thread,sender,recipient,body,ts) VALUES('admin',?1,?2,'admin',?3,?4)").bind(thread,me.phone,body,Date.now()).run();
   return J({ok:true,thread})}
  const post=await env.DB.prepare('SELECT * FROM posts WHERE id=?1').bind(String(b.postId||'')).first();
  if(!post)return J({error:'This post is no longer available.'},404);
  if(await lim())return J({error:'Too many messages. Please try again later.'},429);
  let thread=String(b.thread||''),to;
  if(post.owner===me.phone){
   const o=thread?await env.DB.prepare('SELECT sender FROM messages WHERE thread=?1 AND post_id=?2 AND sender!=?3 LIMIT 1').bind(thread,post.id,me.phone).first():null;
   if(!o)return J({error:'Conversation not found.'},404);to=o.sender}
  else{
   const ex=await env.DB.prepare('SELECT thread FROM messages WHERE post_id=?1 AND (sender=?2 OR recipient=?2) LIMIT 1').bind(post.id,me.phone).first();
   if(ex)thread=ex.thread;
   else{if(post.status!=='approved'||post.country_code!==cc)return J({error:'This post is not available to you.'},403);thread=rnd(6)}
   to=post.owner}
  await env.DB.prepare('INSERT INTO messages(post_id,thread,sender,recipient,body,ts) VALUES(?1,?2,?3,?4,?5,?6)').bind(post.id,thread,me.phone,to,body,Date.now()).run();
  return J({ok:true,thread})}
 if(p==='/api/posts'&&m==='POST'){
  if(!usr)return J({error:'Please log in to post.'},401);
  const t=b.t==='H'?'H':'W',plan=await env.DB.prepare('SELECT * FROM plans WHERE id=?1').bind(String(b.plan||'')).first();
  if(!plan||plan.type!==t)return J({error:'Please select a valid plan for this post type.'},400);
  if(!/^[A-Z]{2}$/.test(cc)||cc==='XX'||cc==='T1')return J({error:'We could not detect your country, so posting is not available right now.'},400);
  const o=clean(b,t);if(o.error)return J(o,400);o.country_code=cc;o.country=regionName(cc);
  let pay='not-required',ref='';
  if(plan.is_free){const u=await env.DB.prepare('SELECT free_week FROM users WHERE phone=?1').bind(me.phone).first();if(u&&u.free_week===week())return J({error:'Your free weekly post has already been used.'},400);await env.DB.prepare('UPDATE users SET free_week=?1 WHERE phone=?2').bind(week(),me.phone).run()}
  else{ref=String(b.paymentRef||'').trim().slice(0,40);if(!ref)return J({error:'Enter your PayPal transaction ID for payment verification.'},400);pay='pending'}
  const d=/^\d{4}-\d{2}-\d{2}$/.test(b.d||'')&&Math.abs(Date.parse(b.d)-Date.parse(today()))<=1.5*864e5?b.d:today(),id='p'+rnd(8);
  await env.DB.prepare('INSERT INTO posts(id,owner,type,position,category,qualification,location,description,whatsapp,country,country_code,currency,name,experience,notice,salary,plan,status,payment_status,payment_ref,color,post_date,email,contact_via) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24)')
   .bind(id,me.phone,t,o.position,o.category,o.qualification,o.location,o.description,o.whatsapp,o.country,o.country_code,o.currency,o.name,o.experience,o.notice,o.salary,plan.id,plan.is_free?'approved':'pending',pay,ref,Math.floor(Math.random()*7),d,o.email,o.via).run();
  return J({ok:true,id})}
 let mt=p.match(/^\/api\/posts\/([\w-]+)$/);
 if(mt&&(m==='PUT'||m==='DELETE')){
  const r=await env.DB.prepare('SELECT * FROM posts WHERE id=?1').bind(mt[1]).first();
  if(!r)return J({error:'Post not found.'},404);
  if(!adm&&r.owner!==me.phone)return J({error:'Not allowed.'},403);
  if(m==='DELETE'){await env.DB.prepare('DELETE FROM posts WHERE id=?1').bind(r.id).run();return J({ok:true})}
  const o=clean(b,r.type);if(o.error)return J(o,400);o.country=r.country;o.country_code=r.country_code;
  await env.DB.prepare('UPDATE posts SET '+COLS+',status=?16 WHERE id=?17').bind(...vals(o),adm?r.status:(r.payment_status==='not-required'?r.status:'pending'),r.id).run();
  return J({ok:true})}
 if(!adm)return J({error:'Admin only.'},403);
 if(p==='/api/admin/header'&&m==='PUT'){const im=String(b.image||'');if(!/^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/.test(im)||im.length>1400000)return J({error:'The image is too large or is not a JPEG.'},400);await env.DB.batch([env.DB.prepare("INSERT OR REPLACE INTO settings(k,v) VALUES('header',?1)").bind(im),env.DB.prepare("INSERT OR REPLACE INTO settings(k,v) VALUES('header_v',?1)").bind(String(Date.now()))]);return J({ok:true})}
 if(p==='/api/admin/header'&&m==='DELETE'){await env.DB.prepare("DELETE FROM settings WHERE k IN ('header','header_v')").run();return J({ok:true})}
 if(p==='/api/admin/posts'&&m==='POST'){
  const t=b.t==='H'?'H':'W',code=String(b.countryCode||'').toUpperCase();
  if(!/^[A-Z]{2}$/.test(code))return J({error:'Choose a country.'},400);
  const o=clean(b,t);if(o.error)return J(o,400);o.country_code=code;o.country=regionName(code);
  const d=/^\d{4}-\d{2}-\d{2}$/.test(b.d||'')&&Math.abs(Date.parse(b.d)-Date.parse(today()))<=1.5*864e5?b.d:today(),id='p'+rnd(8);
  await env.DB.prepare('INSERT INTO posts(id,owner,type,position,category,qualification,location,description,whatsapp,country,country_code,currency,name,experience,notice,salary,plan,status,payment_status,payment_ref,color,post_date,email,contact_via) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24)')
   .bind(id,'admin',t,o.position,o.category,o.qualification,o.location,o.description,o.whatsapp,o.country,o.country_code,o.currency,o.name,o.experience,o.notice,o.salary,'admin','approved','not-required','',Math.floor(Math.random()*7),d,o.email,o.via).run();
  return J({ok:true,id})}

 if(p==='/api/admin/messages'&&m==='GET'){
  const rows=(await env.DB.prepare("SELECT * FROM messages WHERE post_id='admin' ORDER BY id DESC LIMIT 500").all()).results;
  return J({messages:rows.map(r=>({id:r.id,thread:r.thread,phone:r.sender==='admin'?r.recipient:r.sender,mine:r.sender==='admin',body:r.body,ts:r.ts,seen:!!r.seen}))})}
 if(p==='/api/admin/messages/read'&&m==='POST'){await env.DB.prepare("UPDATE messages SET seen=1 WHERE thread=?1 AND recipient='admin'").bind(String(b.thread||'')).run();return J({ok:true})}
 if(p==='/api/admin/messages'&&m==='POST'){
  const body=String(b.body||'').trim().slice(0,500),u=await env.DB.prepare("SELECT sender FROM messages WHERE thread=?1 AND post_id='admin' AND sender!='admin' LIMIT 1").bind(String(b.thread||'')).first();
  if(!body||!u)return J({error:'Message or conversation not found.'},400);
  await env.DB.prepare("INSERT INTO messages(post_id,thread,sender,recipient,body,ts) VALUES('admin',?1,'admin',?2,?3,?4)").bind(String(b.thread),u.sender,body,Date.now()).run();
  return J({ok:true})}
 mt=p.match(/^\/api\/admin\/posts\/([\w-]+)\/(approve|reject|payok|payno)$/);
 if(mt&&m==='POST'){
  const r=await env.DB.prepare('SELECT * FROM posts WHERE id=?1').bind(mt[1]).first();
  if(!r)return J({error:'Post not found.'},404);
  const a=mt[2];
  if(a==='payok')await env.DB.prepare("UPDATE posts SET payment_status='verified' WHERE id=?1").bind(r.id).run();
  else if(a==='payno')await env.DB.prepare("UPDATE posts SET payment_status='rejected' WHERE id=?1").bind(r.id).run();
  else if(a==='reject')await env.DB.prepare("UPDATE posts SET status='rejected' WHERE id=?1").bind(r.id).run();
  else{if(r.payment_status!=='verified'&&r.payment_status!=='not-required')return J({error:'Verify the payment first.'},400);await env.DB.prepare("UPDATE posts SET status='approved' WHERE id=?1").bind(r.id).run()}
  return J({ok:true})}
 if(p==='/api/admin/plans'&&m==='PUT'){
  const pl=(Array.isArray(b.plans)?b.plans:[]).slice(0,20),L=b.links||{};
  await env.DB.batch([env.DB.prepare('DELETE FROM plans'),...pl.map(x=>{const l=String(L[x.id]||'').slice(0,500);return env.DB.prepare('INSERT INTO plans(id,type,name,price,is_free,payment_link) VALUES(?1,?2,?3,?4,?5,?6)').bind(String(x.id).slice(0,40),x.type==='H'?'H':'W',String(x.name||'').slice(0,80),Number(x.price)||0,x.free?1:0,!x.free&&/^https?:\/\//i.test(l)?l:null)})]);
  return J({ok:true})}
 return J({error:'Not found.'},404)}
export default{async fetch(req,env){
 const p=new URL(req.url).pathname;
 if(!p.startsWith('/api/'))return env.ASSETS.fetch(req);
 try{await init(env);return await api(req,env,p,req.method,req.headers.get('cf-connecting-ip')||'x')}
 catch(e){return J({error:'Server error. Please try again.'},500)}}};
