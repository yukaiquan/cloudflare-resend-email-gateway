import PostalMime from 'postal-mime';
import {inboundBudget} from './security.js';
import {MAX_RAW,LIMITS,enabled,ready,id,now,one,all,run,stmt,changed,key,readBytes,oneLine,safeText,filename,messageIds,digest} from './common.js';

// Normal SMTP acknowledgement happens only after both raw storage and D1 commit.
export async function receiveEmail(message,env) {
  if(!enabled(env)||!ready(env))throw new Error('Webmail unavailable');
  const recipient=String(message.to||'');
  const m=await one(env,'SELECT id FROM mailboxes WHERE address=? COLLATE NOCASE AND inbound_enabled=1',recipient);
  if(!m){message.setReject('Recipient unavailable');return;}
  if(!Number.isSafeInteger(message.rawSize)||message.rawSize<0||message.rawSize>MAX_RAW){message.setReject('Message too large');return;}
  // Temporarily defer intake when a protective quota is reached; no SMTP success is returned.
  await inboundBudget(env,m.id,message.rawSize);
  const mid=id(), t=now(), rawKey=key(m.id,mid,'raw.eml');
  await run(env,`INSERT INTO ingress(mailbox_id,id,envelope_sender,raw_key,raw_bytes,state,created_at,updated_at) VALUES(?,?,?,?,?,'pending',?,?)`,m.id,mid,oneLine(message.from,254),rawKey,message.rawSize,t,t);
  const raw=await readBytes(message.raw,MAX_RAW);
  if(raw.byteLength!==message.rawSize)throw new Error('Incomplete mail stream');
  const stored=await env.MAIL_OBJECTS.put(rawKey,raw,{httpMetadata:{contentType:'message/rfc822'}});
  if(!stored||stored.size!==raw.byteLength)throw new Error('Raw mail storage unavailable');
  await acceptStored(env,{mailbox_id:m.id,id:mid,envelope_sender:oneLine(message.from,254),raw_key:rawKey,created_at:t});
}
async function acceptStored(env,row) {
  const t=now();
  await env.MAIL_DB.batch([
    stmt(env,`INSERT OR IGNORE INTO messages(mailbox_id,id,direction,folder,subject,preview,sender,envelope_sender,received_or_sent_at,unread,raw_key,created_at,updated_at) VALUES(?,?,'inbound','inbox','(Processing mail)','Original message safely stored; parsing pending.',?,?,?,1,?,?,?)`,row.mailbox_id,row.id,row.envelope_sender,row.envelope_sender,row.created_at,row.raw_key,row.created_at,t),
    stmt(env,`UPDATE ingress SET state='stored',message_id=id,updated_at=? WHERE mailbox_id=? AND id=? AND state='pending'`,t,row.mailbox_id,row.id)
  ]);
}
function addressStrings(list) { return (Array.isArray(list)?list:[]).flatMap(a=>a.group||[a]).map(a=>oneLine(a.address,254)).filter(Boolean).slice(0,100); }
function htmlAsText(html) { return String(html||'').replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/gi,'').replace(/<\/(p|div|tr|li|h[1-6])\s*>|<br\s*\/?>/gi,'\n').replace(/<[^>]*>/g,'').replace(/&nbsp;/gi,' ').replace(/&lt;/gi,'<').replace(/&gt;/gi,'>').replace(/&amp;/gi,'&'); }
export async function parseStored(env,row) {
  const lease=id(), t=now(), mid=row.id, mb=row.mailbox_id;
  const r=await run(env,`UPDATE ingress SET state='parsing',lease_token=?,lease_until=?,attempts=attempts+1,updated_at=? WHERE mailbox_id=? AND id=? AND (state='stored' OR (state='parsing' AND lease_until<?)) AND attempts<5 AND (retry_after IS NULL OR retry_after<=?)`,lease,t+120000,t,mb,mid,t,t);
  if(!changed(r))return false;
  const staged=[];
  try {
    const object=await env.MAIL_OBJECTS.get(row.raw_key);if(!object)throw new Error('RAW_MISSING');
    const parsed=await PostalMime.parse(await object.arrayBuffer(),LIMITS);
    const text=safeText(parsed.text||htmlAsText(parsed.html),2*1024*1024);
    const subject=oneLine(parsed.subject,998)||'(No subject)';
    const sender=oneLine(parsed.from?.address,254)||row.envelope_sender;
    const to=addressStrings(parsed.to),cc=addressStrings(parsed.cc),replyTo=addressStrings(parsed.replyTo);
    // Incoming Bcc is never displayed or used for reply-all.
    const refs=messageIds(parsed.references), reply=messageIds(parsed.inReplyTo).at(-1)||null, internetId=messageIds(parsed.messageId).at(-1)||null;
    // MIME Message-ID/From/References are untrusted. Until RFC 8601 verification is
    // implemented and the actual MX path is confirmed, do not auto-join inbound threads.
    // Explicit user-initiated replies still use the selected message's own thread.
    const threadId=id(), bodyKey=key(mb,mid,`body-${lease}.json`);
    const files=parsed.attachments||[];let size=0;const attachments=[];
    for(let i=0;i<files.length;i++){const a=files[i], bytes=new Uint8Array(a.content);size+=bytes.byteLength;if(size>MAX_RAW)throw new Error('ATTACHMENT_LIMIT');
      const objectKey=key(mb,mid,`parse-${lease}/${i}`);await env.MAIL_OBJECTS.put(objectKey,bytes);staged.push(objectKey);attachments.push({id:id(),filename:filename(a.filename),type:oneLine(a.mimeType,100)||'application/octet-stream',cid:oneLine(a.contentId,250)||null,bytes:bytes.byteLength,objectKey,hash:await digest(bytes)});}
    // A fingerprint is used only to identify possible duplicates, never to discard mail.
    const fp=await digest(JSON.stringify([internetId,row.envelope_sender,subject,sender,to,cc,replyTo,await digest(text),attachments.map(a=>[a.filename,a.hash])]));
    await env.MAIL_OBJECTS.put(bodyKey,JSON.stringify({text,html: safeText(parsed.html,2*1024*1024),to,cc,replyTo}));staged.push(bodyKey);
    const duplicate=await one(env,`SELECT id FROM ingress WHERE mailbox_id=? AND stable_fingerprint=? AND id<>? AND state IN ('indexed','possible_duplicate') LIMIT 1`,mb,fp,mid);
    // Commit only if our lease is still current. Conditional INSERTs prevent stale workers from linking blobs.
    const guard=`EXISTS (SELECT 1 FROM ingress WHERE mailbox_id=? AND id=? AND state='parsing' AND lease_token=?)`;
    const statements=[stmt(env,`INSERT OR IGNORE INTO threads(mailbox_id,id,subject,updated_at) SELECT ?,?,?,? WHERE ${guard}`,mb,threadId,subject,t,mb,mid,lease),
      stmt(env,`UPDATE messages SET thread_id=?,subject=?,preview=?,sender=?,recipients_json=?,reply_to_json=?,internet_message_id=?,reply_message_id=?,references_json=?,body_key=?,auth_result='unverified',updated_at=? WHERE mailbox_id=? AND id=? AND ${guard}`,threadId,subject,oneLine(text,250),sender,JSON.stringify(to),JSON.stringify(replyTo),internetId,reply,JSON.stringify(refs),bodyKey,t,mb,mid,mb,mid,lease),
      ...attachments.map(a=>stmt(env,`INSERT INTO attachments(mailbox_id,id,message_id,filename,content_type,content_id,bytes,object_key) SELECT ?,?,?,?,?,?,?,? WHERE ${guard}`,mb,a.id,mid,a.filename,a.type,a.cid,a.bytes,a.objectKey,mb,mid,lease)),
      stmt(env,`UPDATE ingress SET state=?,stable_fingerprint=?,lease_token=NULL,lease_until=NULL,retry_after=NULL,updated_at=? WHERE mailbox_id=? AND id=? AND lease_token=?`,duplicate?'possible_duplicate':'indexed',fp,now(),mb,mid,lease)];
    const results=await env.MAIL_DB.batch(statements);if(!changed(results.at(-1))){for(const k of staged)await env.MAIL_OBJECTS.delete(k).catch(()=>{});return false;}return true;
  }catch(e){
    // D1 may have committed despite a transport error: never remove referenced objects.
    for(const k of staged){try{const ref=await one(env,'SELECT 1 AS found FROM messages WHERE body_key=? UNION ALL SELECT 1 FROM attachments WHERE object_key=? LIMIT 1',k,k);if(!ref)await env.MAIL_OBJECTS.delete(k);}catch{}}
    await run(env,`UPDATE ingress SET state=CASE WHEN attempts>=5 THEN 'failed' ELSE 'stored' END, failure_code='PARSE_FAILED',retry_after=?,lease_until=NULL,lease_token=NULL,updated_at=? WHERE mailbox_id=? AND id=? AND lease_token=?`,now()+60000,now(),mb,mid,lease);
    // No sender, subject, raw content or exception is logged.
    console.warn('webmail_parse_failed');return false;
  }
}
export async function processInbox(env) {
  if(!enabled(env)||!ready(env))return;
  const t=now();
  // Recover objects already committed to R2 but not indexed in D1. Missing objects are retained for diagnosis.
  const pending=await all(env,`SELECT * FROM ingress WHERE state='pending' AND updated_at<? ORDER BY updated_at LIMIT 10`,t-60000);
  for(const row of pending){const o=await env.MAIL_OBJECTS.head(row.raw_key);if(o&&o.size===row.raw_bytes)await acceptStored(env,row);else await run(env,`UPDATE ingress SET state=CASE WHEN created_at<? THEN 'failed' ELSE 'pending' END, failure_code=CASE WHEN created_at<? THEN 'RAW_MISSING' ELSE failure_code END,updated_at=? WHERE mailbox_id=? AND id=? AND state='pending'`,t-86400000,t-86400000,t,row.mailbox_id,row.id);}
  await run(env,`UPDATE ingress SET state='failed',failure_code='PARSE_FAILED' WHERE state='parsing' AND lease_until<? AND attempts>=5`,t);
  const rows=await all(env,`SELECT * FROM ingress WHERE (state='stored' OR (state='parsing' AND lease_until<?)) AND attempts<5 AND (retry_after IS NULL OR retry_after<=?) ORDER BY created_at LIMIT 3`,t,t);
  for(const row of rows)await parseStored(env,row);
}
