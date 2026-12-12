import {createHmac,timingSafeEqual} from 'node:crypto';
import {createClient} from '@supabase/supabase-js';
export default async function handler(req,res){
res.setHeader('Cache-Control','no-store');
if(req.method!=='POST')return res.status(405).end();
const token=process.env.TELEGRAM_BOT_TOKEN,key=process.env.SUPABASE_SERVICE_ROLE_KEY;
if(!token||!key)return res.status(503).json({error:'Server configuration pending'});
try{
const {initData,action}=typeof req.body==='string'?JSON.parse(req.body):req.body;
if(typeof initData!=='string'||!['state','spin','daily'].includes(action))return res.status(400).end();
const p=new URLSearchParams(initData),hash=p.get('hash');p.delete('hash');
const check=[...p.entries()].sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,v])=>k+'='+v).join('\n');
const secret=createHmac('sha256','WebAppData').update(token).digest();
const expected=createHmac('sha256',secret).update(check).digest();
const age=Date.now()/1000-Number(p.get('auth_date'));
if(!hash||!/^[a-f0-9]{64}$/i.test(hash)||!timingSafeEqual(expected,Buffer.from(hash,'hex'))||!Number.isFinite(age)||age< -60||age>3600)return res.status(401).json({error:'Invalid Telegram session'});
const u=JSON.parse(p.get('user'));if(!Number.isSafeInteger(u.id)||u.id<=0)return res.status(401).end();
const db=createClient('https://ufrjykfnknvdfthjawru.supabase.co',key,{auth:{persistSession:false,autoRefreshToken:false}});
const {data,error}=await db.rpc('cosmo_action',{p_id:u.id,p_name:u.first_name||'',p_action:action});
if(error)return res.status(500).json({error:'Database action failed'});
return res.json(data);
}catch{return res.status(400).json({error:'Invalid request'})}
}
