import crypto from 'node:crypto';
import { getStore } from '@netlify/blobs';
import { getContent, validateContent } from '../lib/content.mjs';
import { seed, library } from '../lib/seed.mjs';

const json=(x,status=200)=>new Response(JSON.stringify(x),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
const fail=(error,status=400)=>json({error},status);
const digest=x=>crypto.createHash('sha256').update(x).digest();
const equal=(a,b)=>crypto.timingSafeEqual(digest(a),digest(b));
// Temporary test credential: server-only salted scrypt verifier. No Netlify env required.
// Do not use this disclosed test password for a production site.
const TEST_SALT=Buffer.from('b9c579490709a813ba6e4e3cc268c210','hex');
const TEST_VERIFIER=Buffer.from('c9eb2b002be3d47177e6c068c44d60531fa86cec60e0a665fd0302c2c87d8537','hex');
const credentialId=TEST_VERIFIER.toString('hex');
function passwordMatches(value){
 if(typeof value!=='string'||value.length>512)return false;
 return crypto.timingSafeEqual(crypto.scryptSync(value,TEST_SALT,32,{N:16384,r:8,p:1}),TEST_VERIFIER);
}
const sessionKey=t=>'sessions-v4/'+digest(t).toString('hex');
const sessionProof=(t,p)=>crypto.createHmac('sha256',t).update('gazebo-v4:'+p).digest('hex');
async function issueSession(db,password){
 const token=crypto.randomBytes(32).toString('hex');
 await db.setJSON(sessionKey(token),{exp:Date.now()+3600000,proof:sessionProof(token,password)});
 return token;
}
async function verified(req,db,password){
 const m=(req.headers.get('authorization')||'').match(/^Bearer ([a-f0-9]{64})$/);
 if(!m)return null;
 const key=sessionKey(m[1]);const session=await db.get(key,{type:'json'});
 if(!session)return null;
 if(session.exp<=Date.now()){await db.delete(key);return null;}
 if(!Number.isFinite(session.exp)||typeof session.proof!=='string'||!equal(session.proof,sessionProof(m[1],password)))return null;
 return key;
}
function itemInput(b,categories){
 const str=(v,n)=>typeof v==='string'?v.trim().slice(0,n):'';
 const nameAr=str(b.nameAr,120),nameEn=str(b.nameEn,120)||nameAr,categoryId=str(b.categoryId,80);
 const price=Number(b.price),image=str(b.image,500);
 if(!nameAr||!categories.some(x=>x.id===categoryId)||b.price===''||b.price==null||!Number.isFinite(price)||price<0||price>50000)throw Error('بيانات الصنف غير صالحة.');
 if(image&&(!/^(?:https?:\/\/|\/(?:media|uploads|src\/assets|assets)\/)/i.test(image)||/[<>"\\\r\n]/.test(image)||image.includes('..')))throw Error('رابط الصورة غير صالح.');
 return {nameAr,nameEn,categoryId, ...(typeof b.customVisual==='string'&&b.customVisual.length<80?{customVisual:b.customVisual}:{}),price:Math.round(price*100)/100,...(image?{image}:{}),descriptionAr:str(b.descriptionAr,300),descriptionEn:str(b.descriptionEn,300),...(b.isTobacco?{isTobacco:true}:{})};
}
const store=()=>getStore({name:'gazebo-menu-v1',consistency:'strong'});
async function allMenu(db){
 const {blobs}=await db.list({prefix:'items/'});
 const records=await Promise.all(blobs.map(async b=>[b.key.slice(6),await db.get(b.key,{type:'json'})]));
 const updates=new Map(records),items=[];
 for(const item of seed.items){const updated=updates.get(item.id);if(!updated?.deleted)items.push(updated?.item||item);updates.delete(item.id);}
 for(const r of updates.values())if(r?.item&&!r.deleted)items.push(r.item);
 const content=await getContent(db);return {...seed,pdfMenuUrl:content.menuPdfUrl,categories:content.categories,items};
}
function mime(b){if(b.length<12)return null;if(b[0]===255&&b[1]===216&&b[2]===255)return ['jpg','image/jpeg'];if(b.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10])))return ['png','image/png'];if(b.toString('ascii',0,4)==='RIFF'&&b.toString('ascii',8,12)==='WEBP')return ['webp','image/webp'];return null;}
export default async function handler(req,context){
 const url=new URL(req.url);
 const path=url.pathname.replace(/^\/(?:\.netlify\/functions\/api|api)(?=\/|$)/,'');
 const method=req.method;
 try{
  if(path.startsWith('/admin/') && !['GET','HEAD'].includes(method) && req.headers.get('origin') && req.headers.get('origin')!==url.origin)return fail('Forbidden',403);
  if(path==='/admin/status'&&method==='GET')return json({needsSetup:false,envManaged:true,version:'4.1.0',authMode:'code-test'});
  if(path==='/admin/setup'||path==='/admin/change-password')return fail('كلمة المرور التجريبية محددة في كود الخادم.',403);
  if(path==='/admin/login'&&method==='POST'){
   const db=store(), key='rate/'+crypto.createHash('sha256').update(context?.ip||'unknown').digest('hex');
   const now=Date.now(),previous=await db.get(key,{type:'json'}),rate=previous?.until>now?previous:{count:0,until:now+600000};
   if(rate.count>=5)return fail('محاولات كثيرة؛ حاول لاحقاً.',429);
   const b=await req.json();
   if(!passwordMatches(b.password)){await db.setJSON(key,{...rate,count:rate.count+1});return fail('كلمة السر غير صحيحة.',401);}
   await db.delete(key);return json({token:await issueSession(db,credentialId),envManaged:true});
  }
  if(path.startsWith('/admin/')){
   const db=store(),key=await verified(req,db,credentialId);
   if(!key)return fail('Authentication required.',401);
   if(path==='/admin/logout'&&method==='POST'){await db.delete(key);return json({ok:true});}
  }
  if(path==='/admin/session'&&method==='GET')return json({authenticated:true,envManaged:true});
  const db=store();
  if(path==='/content'&&method==='GET')return json(await getContent(db));
  if(path==='/admin/content'&&method==='GET')return json(await getContent(db));
  if((path==='/admin/content'&&method==='PUT')||(path==='/admin/content/restore'&&method==='POST')){
   let next;const old=await getContent(db);
   try{next=path.endsWith('/restore')?await db.get('site/content-backup-v2',{type:'json'}):await req.json();if(!next)return fail('لا توجد نسخة سابقة.',404);next=validateContent(next);}catch(e){return fail(e.message);}
   const menu=await allMenu(db);if(menu.items.some(x=>!next.categories.some(c=>c.id===x.categoryId)))return fail('لا يمكن حذف قسم يحتوي على أصناف. انقل الأصناف أو احذفها أولاً.');
   await db.setJSON('site/content-backup-v2',old);await db.setJSON('site/content-v2',next);return json({content:next,menu:await allMenu(db)});
  }
  if(path==='/menu'&&method==='GET')return json(await allMenu(db));
  const upload=path.match(/^\/uploads\/(dish-[\w-]+\.(?:jpg|png|webp))$/);
  if(upload&&method==='GET'){
   const result=await db.getWithMetadata('uploads/'+upload[1],{type:'arrayBuffer'});
   if(!result)return fail('Not found',404);
   return new Response(result.data,{headers:{'Content-Type':result.metadata?.type||'application/octet-stream','Cache-Control':'public,max-age=604800','X-Content-Type-Options':'nosniff'}});
  }
  if(path==='/admin/media-library'&&method==='GET'){
   const {blobs}=await db.list({prefix:'uploads/'});
   return json({images:[...library,...blobs.map(x=>({url:'/'+x.key,label:x.key.slice(8),group:'uploads'}))]});
  }
  if(path==='/admin/upload'&&method==='POST'){
   const b=await req.json();if(typeof b.dataBase64!=='string'||b.dataBase64.length>4000000)return fail('حجم الصورة كبير جداً.');
   const bytes=Buffer.from(b.dataBase64.replace(/^data:image\/[a-zA-Z0-9.+-]+;base64,/,''),'base64'),kind=mime(bytes);
   if(bytes.length>2.5*1024*1024||!kind)return fail('الصورة يجب أن تكون JPG أو PNG أو WebP وبحجم لا يتجاوز 2.5 MB.');
   const name='dish-'+Date.now()+'-'+crypto.randomBytes(8).toString('hex')+'.'+kind[0];
   await db.set('uploads/'+name,bytes,{metadata:{type:kind[1]}});return json({url:'/uploads/'+name},201);
  }
  if(path==='/admin/menu/items'&&method==='POST'){
   let item;try{item=itemInput(await req.json(),(await getContent(db)).categories);}catch(e){return fail(e.message);}
   item={id:'item-'+crypto.randomUUID(),...item};await db.setJSON('items/'+item.id,{item});return json({item,menu:await allMenu(db)},201);
  }
  const edit=path.match(/^\/admin\/menu\/items\/([A-Za-z0-9_-]{1,80})$/);
  if(edit&&(method==='PUT'||method==='DELETE')){
   const id=edit[1],menu=await allMenu(db),old=menu.items.find(x=>x.id===id);if(!old)return fail('الصنف غير موجود.',404);
   if(method==='DELETE'){await db.setJSON('items/'+id,{deleted:true});return json({deletedId:id,menu:await allMenu(db)});}
   let item;try{item={id,...itemInput({...old,...await req.json()},menu.categories)};}catch(e){return fail(e.message);}
   await db.setJSON('items/'+id,{item});return json({item,menu:await allMenu(db)});
  }
  return fail('Not found',404);
 }catch(e){console.error('Gazebo API error:',e?.message);return fail('تعذر إتمام الطلب.',500);}
}
