import {enabled,ready,response,HttpError,fail,requireSameOrigin,readJson,one,all,run,changed,mailbox,bodyObject,download,now,parseJson} from './common.js';
import {createDraft,saveDraft,sendDraft,retryPending} from './outbox.js';
import {actionBudget,searchBudget} from './security.js';
const folders=new Set(['inbox','sent','drafts','archive','spam','trash','starred']);
const messageFields=`m.id,m.thread_id,m.direction,m.folder,m.previous_folder,m.subject,m.preview,m.sender,m.recipients_json,m.received_or_sent_at,m.unread,m.starred,m.version,m.updated_at,(SELECT state FROM ingress i WHERE i.mailbox_id=m.mailbox_id AND i.message_id=m.id LIMIT 1) AS ingress_state,(SELECT state FROM outbox o WHERE o.mailbox_id=m.mailbox_id AND o.message_id=m.id) AS send_state,(SELECT COUNT(*) FROM attachments a WHERE a.mailbox_id=m.mailbox_id AND a.message_id=m.id) AS attachment_count`;
async function detail(env,mb,mid){
  const m=await one(env,`SELECT ${messageFields},m.raw_key,m.body_key,m.reply_to_json,m.internet_message_id,m.envelope_sender,m.auth_result FROM messages m WHERE m.mailbox_id=? AND m.id=?`,mb.id,mid);if(!m)fail(404,'Message not found');
  const body=await bodyObject(env,m.body_key);const attachments=await all(env,'SELECT id,filename,content_type,bytes FROM attachments WHERE mailbox_id=? AND message_id=?',mb.id,mid);
  const {raw_key,body_key,...meta}=m;const o=await one(env,'SELECT id,state,provider_id FROM outbox WHERE mailbox_id=? AND message_id=?',mb.id,mid);
  return {...meta,raw_available:Boolean(raw_key),text:typeof body.text==='string'?body.text:'',to:body.to||parseJson(m.recipients_json),cc:body.cc||[],bcc:m.direction==='outbound'?body.bcc||[]:[],replyTo:body.replyTo||parseJson(m.reply_to_json),attachments,send:o,draftAttachments:m.folder==='drafts'?body.attachments||[]:[]};
}
export async function webmailRoutes(request,env,actor){
  try{
    if(!enabled(env))fail(404,'Webmail disabled');if(!ready(env))fail(503,'Webmail storage not configured');if(!actor?.issuer||!actor?.subject)fail(403,'Stable Access identity required');
    const u=new URL(request.url),p=u.pathname.split('/').filter(Boolean),method=request.method;if(!['GET','POST','PATCH'].includes(method))fail(405,'Method not allowed');if(method!=='GET')requireSameOrigin(request);
    if(p.length===2&&method==='GET')return response({identity:{issuer:actor.issuer,subject:actor.subject},mailboxes:await all(env,`SELECT b.id,b.address,b.display_name,b.inbound_enabled,b.outbound_enabled,a.role,(SELECT COUNT(*) FROM messages m WHERE m.mailbox_id=b.id AND m.folder='inbox' AND m.unread=1) AS unread FROM mailboxes b JOIN mailbox_members a ON b.id=a.mailbox_id WHERE a.issuer=? AND a.subject=? ORDER BY b.address`,actor.issuer,actor.subject)});
    const mb=await mailbox(env,actor,p[2],method!=='GET');if(method!=='GET')await actionBudget(env,actor);const kind=p[3],mid=p[4],action=p[5];
    if(kind==='messages'&&!mid&&method==='GET'){
      const folder=u.searchParams.get('folder')||'inbox';if(!folders.has(folder))fail(400,'Invalid folder');const q=(u.searchParams.get('q')||'').trim().slice(0,200);const cursor=u.searchParams.get('cursor');let where=folder==='starred'?"m.starred=1 AND m.folder<>'trash'":'m.folder=?';const args=folder==='starred'?[mb.id]:[mb.id,folder];
      if(q){await searchBudget(env,actor);const like='%'+q.replace(/[\\%_]/g,'\\$&')+'%';where+=` AND (m.subject LIKE ? ESCAPE '\\' OR m.sender LIKE ? ESCAPE '\\' OR m.preview LIKE ? ESCAPE '\\' OR m.recipients_json LIKE ? ESCAPE '\\')`;args.push(like,like,like,like);}
      if(cursor){const split=cursor.split(':');const time=Number(split[0]);if(split.length!==2||!Number.isSafeInteger(time)||!/^[a-f0-9-]{36}$/.test(split[1]))fail(400,'Invalid cursor');where+=' AND (m.received_or_sent_at<? OR (m.received_or_sent_at=? AND m.id<?))';args.push(time,time,split[1]);}
      const rows=await all(env,`SELECT ${messageFields} FROM messages m WHERE m.mailbox_id=? AND ${where} ORDER BY m.received_or_sent_at DESC,m.id DESC LIMIT 31`,...args);const items=rows.slice(0,30),last=items.at(-1);return response({items,next:rows.length>30?`${last.received_or_sent_at}:${last.id}`:null});
    }
    if(kind==='messages'&&mid&&!action&&method==='GET')return response(await detail(env,mb,mid));
    if(kind==='messages'&&mid&&action==='raw'&&method==='GET'){const m=await one(env,'SELECT raw_key FROM messages WHERE mailbox_id=? AND id=?',mb.id,mid);if(!m?.raw_key)fail(404,'Original not found');return download(env,m.raw_key,'message.eml');}
    if(kind==='messages'&&mid&&!action&&method==='PATCH'){
      const b=await readJson(request),m=await one(env,'SELECT * FROM messages WHERE mailbox_id=? AND id=?',mb.id,mid);if(!m)fail(404,'Message not found');const values=[],args=[];
      for(const field of ['unread','starred'])if(typeof b[field]==='boolean'){values.push(`${field}=?`);args.push(Number(b[field]));}
      if(b.folder!==undefined){if(m.folder==='drafts' && await one(env,'SELECT id FROM outbox WHERE mailbox_id=? AND message_id=?',mb.id,mid))fail(409,'Draft has an active or completed send record');if(!['archive','spam','trash','restore'].includes(b.folder)||m.folder==='drafts'&&b.folder!=='trash')fail(400,'Invalid folder transition');if(m.folder==='trash'&&b.folder==='restore'){values.push('folder=?','previous_folder=NULL');args.push(m.previous_folder|| (m.direction==='inbound'?'inbox':'sent'));}else if(b.folder!=='restore'&&m.folder!==b.folder){values.push('previous_folder=?','folder=?');args.push(m.folder==='trash'?m.previous_folder:m.folder,b.folder);}else if(b.folder==='restore'&&m.folder!=='trash'){values.push('folder=?','previous_folder=NULL');args.push(m.direction==='inbound'?'inbox':'sent');}}
      if(values.length){values.push('updated_at=?');args.push(now(),mb.id,mid);let guard='';if(b.folder!==undefined){guard=" AND folder=? AND version=? AND (folder<>'drafts' OR NOT EXISTS(SELECT 1 FROM outbox WHERE mailbox_id=messages.mailbox_id AND message_id=messages.id))";args.push(m.folder,m.version);}const result=await run(env,`UPDATE messages SET ${values.join(',')} WHERE mailbox_id=? AND id=?${guard}`,...args);if(!changed(result))fail(409,'Message changed; refresh');}return response({ok:true});
    }
    if(kind==='attachments'&&mid&&!action&&method==='GET'){const a=await one(env,'SELECT filename,object_key FROM attachments WHERE mailbox_id=? AND id=?',mb.id,mid);if(!a)fail(404,'Attachment not found');return download(env,a.object_key,a.filename);}
    if(kind==='threads'&&mid&&!action&&method==='GET'){const rows=await all(env,'SELECT id,subject,received_or_sent_at,direction FROM messages WHERE mailbox_id=? AND thread_id=? ORDER BY received_or_sent_at,id LIMIT 50',mb.id,mid);if(!rows.length)fail(404,'Thread not found');return response({items:rows});}
    if(kind==='drafts'&&!mid&&method==='POST')return response(await createDraft(env,mb,await readJson(request)),201);
    if(kind==='drafts'&&mid&&!action&&method==='PATCH')return response(await saveDraft(env,mb,mid,await readJson(request)));
    if(kind==='drafts'&&mid&&action==='send'&&method==='POST'){const b=await readJson(request);return response(await sendDraft(env,mb,mid,Number(b.version),actor));}
    if(kind==='outbox'&&mid&&method==='GET'){const o=await one(env,'SELECT id,state,provider_id FROM outbox WHERE mailbox_id=? AND id=?',mb.id,mid);if(!o)fail(404,'Send not found');return response(o);}
    if(kind==='outbox'&&mid&&action==='resume'&&method==='POST')return response(await retryPending(env,mb,mid,actor));
    fail(404,'Not found');
  }catch(e){if(e instanceof HttpError)return response({error:e.message},e.status);console.warn('webmail_request_failed');return response({error:'Mailbox temporarily unavailable'},503);}
}
