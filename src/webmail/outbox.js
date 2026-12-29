import {MAX_ATTACH,MAX_JSON,id,now,one,all,run,stmt,changed,key,oneLine,safeText,filename,addresses,messageIds,digest,bodyObject,fail,mailbox} from './common.js';
import {validBase64,draftBudget,outboundBudget} from './security.js';

function decodeAttachment(a){
  const b64=String(a?.content||'');if(b64.length>Math.ceil(MAX_ATTACH/3)*4||!validBase64(b64))fail(400,'Invalid attachment');
  const b=typeof Uint8Array.fromBase64==='function'?Uint8Array.fromBase64(b64):Uint8Array.from(atob(b64),c=>c.charCodeAt(0));return {filename:filename(a.filename),content:b64,type:oneLine(a.contentType,100)||'application/octet-stream',bytes:b};
}
function normalizedDraft(body){
  const to=addresses(body.to),cc=addresses(body.cc),bcc=addresses(body.bcc),replyTo=addresses(body.replyTo);
  if(to.length+cc.length+bcc.length+replyTo.length>50)fail(400,'Too many recipients');
  const subject=oneLine(body.subject,998);if(new TextEncoder().encode(subject).length>998)fail(400,'Subject too long');
  const text=String(body.text||'');if(new TextEncoder().encode(text).length>2*1024*1024)fail(413,'Message too large');
  const files=body.attachments??[];if(!Array.isArray(files)||files.length>30)fail(400,'Too many attachments');
  let total=0;const attachments=files.map(a=>{const x=decodeAttachment(a);total+=x.bytes.byteLength;if(total>MAX_ATTACH)fail(413,'Attachments exceed 10 MiB');return x;});
  return {to,cc,bcc,replyTo,subject,text,attachments};
}
export async function createDraft(env,mb,body){
  const prepared=normalizedDraft(body); // Validate once before creating a durable placeholder.
  const mid=id(), thread=id(), t=now();let reply=null,refs=[],threadId=thread;
  if(body.parentId){const parent=await one(env,'SELECT * FROM messages WHERE mailbox_id=? AND id=?',mb.id,String(body.parentId));if(!parent)fail(404,'Parent not found');if(body.mode==='reply'||body.mode==='reply-all'){reply=messageIds(parent.internet_message_id).at(-1)||null;refs=[...messageIds(parent.references_json),...(reply?[reply]:[])].slice(-30);threadId=parent.thread_id||thread;}}
  await env.MAIL_DB.batch([stmt(env,'INSERT OR IGNORE INTO threads(mailbox_id,id,subject,updated_at) VALUES(?,?,?,?)',mb.id,threadId,'',t),stmt(env,`INSERT INTO messages(mailbox_id,id,thread_id,direction,folder,sender,reply_message_id,references_json,received_or_sent_at,created_at,updated_at) VALUES(?,?,?,'outbound','drafts',?,?,?,?,?,?)`,mb.id,mid,threadId,mb.address,reply,JSON.stringify(refs),t,t,t)]);
  return saveDraft(env,mb,mid,{...body,version:1},prepared);
}
export async function saveDraft(env,mb,mid,body,prepared){
  const version=Number(body.version);if(!Number.isSafeInteger(version)||version<1)fail(400,'Draft version required');
  const existing=await one(env,`SELECT * FROM messages WHERE mailbox_id=? AND id=? AND folder='drafts' AND direction='outbound' AND version=? AND NOT EXISTS(SELECT 1 FROM outbox WHERE mailbox_id=? AND message_id=?)`,mb.id,mid,version,mb.id,mid);if(!existing)fail(409,'Draft changed or already sending');
  const d=prepared||normalizedDraft(body),t=now(),revision=id(),bodyKey=key(mb.id,mid,`draft-${revision}.json`);
  const bodyJSON=JSON.stringify({text:d.text,to:d.to,cc:d.cc,bcc:d.bcc,replyTo:d.replyTo,attachments:d.attachments.map(a=>({filename:a.filename,content:a.content,contentType:a.type}))});
  await draftBudget(env,mb.id,new TextEncoder().encode(bodyJSON).length+d.attachments.reduce((n,a)=>n+a.bytes.byteLength,0));
  const oldAttachments=await all(env,'SELECT object_key FROM attachments WHERE mailbox_id=? AND message_id=?',mb.id,mid);
  const oldKeys=[existing.body_key,...oldAttachments.map(a=>a.object_key)].filter(Boolean);
  const entries=[];for(let i=0;i<d.attachments.length;i++){const a=d.attachments[i],objectKey=key(mb.id,mid,`draft-${revision}/${i}`);await env.MAIL_OBJECTS.put(objectKey,a.bytes);entries.push({id:id(),filename:a.filename,type:a.type,bytes:a.bytes.byteLength,objectKey});}
  await env.MAIL_OBJECTS.put(bodyKey,bodyJSON);
  // A versioned CAS protects both the draft and its attachment set. All SQL executes atomically.
  const guard=`EXISTS(SELECT 1 FROM messages WHERE mailbox_id=? AND id=? AND version=? AND folder='drafts' AND NOT EXISTS(SELECT 1 FROM outbox WHERE mailbox_id=? AND message_id=?))`,args=[mb.id,mid,version,mb.id,mid];
  const batch=[stmt(env,`DELETE FROM attachments WHERE mailbox_id=? AND message_id=? AND ${guard}`,mb.id,mid,...args),...entries.map(a=>stmt(env,`INSERT INTO attachments(mailbox_id,id,message_id,filename,content_type,bytes,object_key) SELECT ?,?,?,?,?,?,? WHERE ${guard}`,mb.id,a.id,mid,a.filename,a.type,a.bytes,a.objectKey,...args)),stmt(env,`UPDATE messages SET subject=?,preview=?,recipients_json=?,reply_to_json=?,body_key=?,version=version+1,updated_at=? WHERE mailbox_id=? AND id=? AND ${guard}`,d.subject,oneLine(d.text,250),JSON.stringify(d.to),JSON.stringify(d.replyTo),bodyKey,t,mb.id,mid,...args)];
  const result=await env.MAIL_DB.batch(batch);if(!changed(result.at(-1))){await deleteUnreferenced(env,[bodyKey,...entries.map(a=>a.objectKey)]);fail(409,'Draft changed or already sending');}await deleteUnreferenced(env,oldKeys);return {id:mid,version:version+1};
}
async function deleteUnreferenced(env,keys){for(const k of keys){try{const ref=await one(env,'SELECT 1 AS found FROM messages WHERE body_key=? OR raw_key=? UNION ALL SELECT 1 FROM attachments WHERE object_key=? UNION ALL SELECT 1 FROM outbox WHERE payload_key=? LIMIT 1',k,k,k,k);if(!ref)await env.MAIL_OBJECTS.delete(k);}catch{}}}
export async function sendDraft(env,mb,mid,version,actor){
  if(!mb.outbound_enabled)fail(403,'Sending disabled for this mailbox');if(!env.RESEND_API_KEY)fail(503,'Sending not configured');
  const existing=await one(env,'SELECT * FROM outbox WHERE mailbox_id=? AND message_id=?',mb.id,mid);
  if(existing)return {id:existing.id,state:existing.state,provider_id:existing.provider_id};
  const m=await one(env,`SELECT * FROM messages WHERE mailbox_id=? AND id=? AND folder='drafts' AND direction='outbound' AND version=?`,mb.id,mid,version);if(!m)fail(409,'Save the latest draft before sending');
  const draft=await bodyObject(env,m.body_key),d=normalizedDraft({...draft,subject:m.subject});if(!d.to.length||!d.subject||!d.text.trim())fail(400,'Recipient, subject and body required');
  const oid=id(),t=now(),payloadKey=key(mb.id,mid,`send-${oid}.json`),requestKey=`webmail-${oid}`;
  const headers={};if(m.reply_message_id){headers['In-Reply-To']=m.reply_message_id;headers.References=messageIds(m.references_json).join(' ');}
  const payload={from:mb.address,to:d.to,subject:d.subject,text:d.text,...(d.cc.length?{cc:d.cc}:{}),...(d.bcc.length?{bcc:d.bcc}:{}),...(d.replyTo.length?{reply_to:d.replyTo}:{}),...(d.attachments.length?{attachments:d.attachments.map(a=>({filename:a.filename,content:a.content,content_type:a.type}))}:{}),...(Object.keys(headers).length?{headers}: {})};
  const serialized=JSON.stringify(payload);if(new TextEncoder().encode(serialized).length>MAX_JSON)fail(413,'Message too large');
  await outboundBudget(env,mb.id,actor,d.to.length+d.cc.length+d.bcc.length);
  await env.MAIL_OBJECTS.put(payloadKey,serialized);
  // Persist exact payload, key, and intent before any provider request. No auto retry beyond the safe window.
  const result=await run(env,`INSERT OR IGNORE INTO outbox(mailbox_id,id,message_id,request_key,payload_key,payload_digest,state,created_at,updated_at,idempotency_expires_at,actor_issuer,actor_subject) SELECT ?,?,?,?,?,?,'pending',?,?,?,?,? WHERE EXISTS(SELECT 1 FROM messages WHERE mailbox_id=? AND id=? AND version=? AND folder='drafts') AND EXISTS(SELECT 1 FROM mailbox_members WHERE mailbox_id=? AND issuer=? AND subject=? AND role IN ('write','admin'))`,mb.id,oid,mid,requestKey,payloadKey,await digest(serialized),t,t,t+23*3600000,actor.issuer,actor.subject,mb.id,mid,version,mb.id,actor.issuer,actor.subject);
  if(!changed(result)){await deleteUnreferenced(env,[payloadKey]);await mailbox(env,actor,mb.id,true);const row=await one(env,'SELECT id,state,provider_id FROM outbox WHERE mailbox_id=? AND message_id=?',mb.id,mid);if(row)return row;fail(409,'Draft changed before send');}
  // Send on the user's explicit request, not on draft save. Durable pending makes interrupted calls recoverable.
  await deliverOutbox(env,mb.id,oid,actor,true);return one(env,'SELECT id,state,provider_id FROM outbox WHERE mailbox_id=? AND id=?',mb.id,oid);
}
export async function deliverOutbox(env,mailboxId,oid,actor,budgeted=false){
  const t=now(),lease=id();const mb=await mailbox(env,actor,mailboxId,true);if(!mb.outbound_enabled||!env.RESEND_API_KEY)return;
  const row=await one(env,'SELECT * FROM outbox WHERE mailbox_id=? AND id=?',mailboxId,oid);if(!row||row.state!=='pending'||row.idempotency_expires_at<=t)return;
  const object=await env.MAIL_OBJECTS.get(row.payload_key);if(!object)fail(503,'Send payload unavailable');const body=await object.text();if(await digest(body)!==row.payload_digest)fail(503,'Send payload integrity error');
  if(!budgeted){const p=JSON.parse(body);await outboundBudget(env,mailboxId,actor,(p.to?.length||0)+(p.cc?.length||0)+(p.bcc?.length||0));}
  const r=await run(env,`UPDATE outbox SET state='sending',lease_token=?,lease_until=?,attempts=attempts+1,updated_at=?,dispatched_by_issuer=?,dispatched_by_subject=? WHERE mailbox_id=? AND id=? AND state='pending' AND idempotency_expires_at>? AND EXISTS(SELECT 1 FROM mailbox_members WHERE mailbox_id=? AND issuer=? AND subject=? AND role IN ('write','admin')) AND EXISTS(SELECT 1 FROM mailboxes WHERE id=? AND outbound_enabled=1)`,lease,t+120000,t,actor.issuer,actor.subject,mailboxId,oid,t,mailboxId,actor.issuer,actor.subject,mailboxId);if(!changed(r))return;
  let state='unknown',provider=null,reason='UPSTREAM_UNKNOWN';
  // Recheck at the last possible point before external delivery. A request already
  // accepted by the remote provider cannot be recalled after revocation.
  try{const current=await mailbox(env,actor,mailboxId,true);if(!current.outbound_enabled)fail(403,'Sending disabled');}catch(e){await run(env,`UPDATE outbox SET state='pending',lease_token=NULL,lease_until=NULL,updated_at=? WHERE mailbox_id=? AND id=? AND lease_token=?`,now(),mailboxId,oid,lease);throw e;}
  try{
    const resp=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:`Bearer ${env.RESEND_API_KEY}`,'Content-Type':'application/json','Idempotency-Key':row.request_key},body,signal:AbortSignal.timeout(15000)});
    if(resp.ok){const data=await resp.json();if(typeof data.id==='string'&&data.id){state='accepted';provider=data.id;reason=null;}}
    else if(resp.status>=400&&resp.status<500&&![408,409,425,429].includes(resp.status)){state='failed';reason='UPSTREAM_REJECTED';}
  }catch{ /* preserve unknown state */ }
  const guard=`EXISTS(SELECT 1 FROM outbox WHERE mailbox_id=? AND id=? AND lease_token=?)`;
  const batch=[];if(state==='accepted')batch.push(stmt(env,`UPDATE messages SET folder='sent',received_or_sent_at=?,updated_at=? WHERE mailbox_id=? AND id=? AND ${guard}`,now(),now(),mailboxId,row.message_id,mailboxId,oid,lease));
  batch.push(stmt(env,`UPDATE outbox SET state=?,provider_id=?,failure_code=?,lease_token=NULL,lease_until=NULL,updated_at=? WHERE mailbox_id=? AND id=? AND lease_token=?`,state,provider,reason,now(),mailboxId,oid,lease));await env.MAIL_DB.batch(batch);
}
export async function recoverOutbox(env){
  // Do not automatically send interrupted user-authorized requests, since membership may have been revoked.
  // A pending request may be resumed explicitly by an authorized writer; a stale sending lease is unknown.
  const t=now();await run(env,`UPDATE outbox SET state='unknown',failure_code='SEND_INTERRUPTED',lease_token=NULL,lease_until=NULL,updated_at=? WHERE state='sending' AND lease_until<?`,t,t);
  await run(env,`UPDATE outbox SET state='unknown',failure_code='SEND_EXPIRED',updated_at=? WHERE state='pending' AND idempotency_expires_at<=?`,t,t);
}
export async function retryPending(env,mb,oid,actor){const row=await one(env,'SELECT * FROM outbox WHERE mailbox_id=? AND id=?',mb.id,oid);if(!row)fail(404,'Send not found');if(!mb.outbound_enabled)fail(403,'Sending disabled');if(row.state==='pending'&&row.idempotency_expires_at>now())await deliverOutbox(env,mb.id,oid,actor);return one(env,'SELECT id,state,provider_id FROM outbox WHERE mailbox_id=? AND id=?',mb.id,oid);}
