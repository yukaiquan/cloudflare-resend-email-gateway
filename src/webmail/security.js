import {now,run,changed,digest,fail} from './common.js';
const MIN=60000,DAY=86400000,MiB=1024*1024;
export function configuredLimit(env,name,fallback,max){const v=Number(env[name]);return Number.isSafeInteger(v)&&v>0&&v<=max?v:fallback;}
// The insert and conditional update are one D1 statement: concurrent isolates cannot exceed one bucket.
// If a later independent bucket rejects, earlier reservations are not refunded (conservative accounting).
export async function consume(env,scope,amount,limit,period){
  if(!Number.isSafeInteger(amount)||amount<0||amount>limit)fail(429,'Usage limit exceeded; try again later');if(amount===0)return;
  const t=now(),start=Math.floor(t/period)*period;
  const result=await run(env,`INSERT INTO rate_buckets(scope,window_start,expires_at,used) VALUES(?,?,?,?) ON CONFLICT(scope,window_start) DO UPDATE SET used=used+excluded.used WHERE used+excluded.used<=?`,scope,start,start+period,amount,limit);
  if(!changed(result))fail(429,'Usage limit exceeded; try again later');
}
export const actorKey=actor=>digest(JSON.stringify([actor.issuer,actor.subject]));
export async function outboundBudget(env,mailbox,actor,recipients){
  const a=await actorKey(actor);
  await consume(env,`send:actor:${a}`,1,configuredLimit(env,'MAIL_SEND_PER_MINUTE',10,200),MIN);
  await consume(env,`send:mailbox:${mailbox}`,1,configuredLimit(env,'MAIL_MAILBOX_SEND_PER_MINUTE',20,1000),MIN);
  await consume(env,'send:account:recipients',recipients,configuredLimit(env,'MAIL_DAILY_RECIPIENT_LIMIT',100,100000),DAY);
}
export async function actionBudget(env,actor){await consume(env,`write:${await actorKey(actor)}`,1,configuredLimit(env,'MAIL_WRITE_PER_MINUTE',60,1000),MIN);}
export async function draftBudget(env,mailbox,bytes){await consume(env,`draft:day:${mailbox}`,bytes,configuredLimit(env,'MAIL_DRAFT_MIB_PER_DAY',200,10240)*MiB,DAY);await consume(env,'draft:account:day',bytes,configuredLimit(env,'MAIL_ACCOUNT_DRAFT_MIB_PER_DAY',500,51200)*MiB,DAY);}
export async function searchBudget(env,actor){await consume(env,`search:${await actorKey(actor)}`,1,configuredLimit(env,'MAIL_SEARCH_PER_MINUTE',60,1000),MIN);}
export async function inboundBudget(env,mailbox,bytes){
  await consume(env,`inbound:mailbox:count:${mailbox}`,1,configuredLimit(env,'MAIL_INBOUND_PER_DAY',200,100000),DAY);
  await consume(env,`inbound:mailbox:bytes:${mailbox}`,bytes,configuredLimit(env,'MAIL_INBOUND_MIB_PER_DAY',100,102400)*MiB,DAY);
  await consume(env,'inbound:account:bytes',bytes,configuredLimit(env,'MAIL_ACCOUNT_INBOUND_MIB_PER_DAY',500,512000)*MiB,DAY);
  await consume(env,'inbound:account:count',1,configuredLimit(env,'MAIL_ACCOUNT_INBOUND_PER_DAY',1000,1000000),DAY);
}
export async function pruneRateBuckets(env){await run(env,`DELETE FROM rate_buckets WHERE (scope,window_start) IN (SELECT scope,window_start FROM rate_buckets WHERE expires_at<? LIMIT 1000)`,now()-DAY);}
// Strict alphabet/padding check, linear scan. Do not use a repeated capturing group on multi-MiB input.
export function validBase64(value){return typeof value==='string'&&value.length%4===0&&/^[A-Za-z0-9+/]*={0,2}$/.test(value);}
