export const MAX_RAW = 25 * 1024 * 1024;
export const MAX_ATTACH = 10 * 1024 * 1024;
export const MAX_JSON = 15 * 1024 * 1024;
export const LIMITS = { maxNestingDepth: 32, maxHeadersSize: 256 * 1024, maxPartCount: 128, maxRfc822NestingDepth: 0, maxForwardedAddresses: 100 };
export const id = () => crypto.randomUUID();
export const now = () => Date.now();
export const enabled = env => String(env.WEBMAIL_ENABLED || '') === '1';
export const ready = env => Boolean(env.MAIL_DB && env.MAIL_OBJECTS);
export const privateHeaders = { 'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
export function response(data, status=200) { return Response.json(data, {status, headers: privateHeaders}); }
export class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }
export const fail = (status, message) => { throw new HttpError(status, message); };
export function stmt(env, query, ...args) { return env.MAIL_DB.prepare(query).bind(...args); }
export async function all(env, query, ...args) { return (await stmt(env, query, ...args).all()).results; }
export async function one(env, query, ...args) { return stmt(env, query, ...args).first(); }
export async function run(env, query, ...args) { return stmt(env, query, ...args).run(); }
export const changed = r => Number(r.meta?.changes || 0) === 1;
export const safeText = (value, max=1000) => String(value ?? '').replace(/\u0000/g, '').slice(0, max);
export const oneLine = (value, max=998) => safeText(value, max).replace(/[\x00-\x1f\x7f]/g, ' ').trim();
export const filename = value => oneLine(value, 160).replace(/[\\/]/g,'_') || 'attachment';
export function parseJson(value, fallback=[]) { try { return JSON.parse(value); } catch { return fallback; } }
export const key = (mailbox, message, suffix) => `mail/${mailbox}/${message}/${suffix}`;
export function requireSameOrigin(request) {
  if (request.headers.get('Origin') !== new URL(request.url).origin || request.headers.get('X-Webmail-Request') !== '1') fail(403, 'Cross-site request rejected');
}
export async function readBytes(stream, max) {
  if (!stream) return new Uint8Array();
  const reader=stream.getReader(); const chunks=[]; let length=0;
  try { for (;;) { const {done,value}=await reader.read(); if(done)break; length+=value.byteLength; if(length>max){await reader.cancel();fail(413,'Request is too large');} chunks.push(value); } }
  finally {reader.releaseLock();}
  const out=new Uint8Array(length); let off=0; for(const chunk of chunks){out.set(chunk,off);off+=chunk.byteLength;} return out;
}
export async function readJson(request) {
  if (!/^application\/json(?:;|$)/i.test(request.headers.get('Content-Type')||'')) fail(415,'JSON required');
  if (Number(request.headers.get('Content-Length')) > MAX_JSON) fail(413,'Request too large');
  const bytes=await readBytes(request.body,MAX_JSON); let body; try{body=JSON.parse(new TextDecoder().decode(bytes));}catch{fail(400,'Invalid JSON');}
  if (!body || typeof body !== 'object' || Array.isArray(body)) fail(400,'Invalid JSON object'); return body;
}
export function emailAddress(value) { const s=String(value||'').trim(); return s.length<=254 && /^[a-zA-Z0-9.!#$%&'*+/=?^_{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/.test(s) && !s.split('@')[0].startsWith('.') && !s.split('@')[0].endsWith('.') && !s.includes('..') ? s : null; }
export function addresses(value) {
  const parts=Array.isArray(value)?value:String(value||'').split(/[,;\n]/); if(parts.length>50)fail(400,'Too many recipients');
  const out=[];const seen=new Set();for(const p of parts){if(!String(p||'').trim())continue;const a=emailAddress(p);if(!a)fail(400,'Invalid recipient address');if(!seen.has(a.toLowerCase())){seen.add(a.toLowerCase());out.push(a);}}return out;
}
export function messageIds(value) { return (String(value||'').match(/<[^<>\s\x00-\x1f]{1,250}>/g)||[]).slice(-30); }
export async function digest(value) { const b=typeof value==='string'?new TextEncoder().encode(value):value;return [...new Uint8Array(await crypto.subtle.digest('SHA-256',b))].map(x=>x.toString(16).padStart(2,'0')).join(''); }
export async function bodyObject(env,k) { if(!k)return {}; const o=await env.MAIL_OBJECTS.get(k);if(!o)fail(503,'Message content temporarily unavailable');return o.json(); }
export async function download(env,objectKey,name) { const o=await env.MAIL_OBJECTS.get(objectKey);if(!o)fail(404,'File not found');return new Response(o.body,{headers:{...privateHeaders,'Content-Type':'application/octet-stream','Content-Disposition':"attachment; filename=\""+filename(name).replace(/[^\x20-\x7e]|[";]/g,'_')+"\"; filename*=UTF-8''"+encodeURIComponent(filename(name)).replace(/['()*]/g,c=>'%'+c.charCodeAt(0).toString(16)),'Content-Length':String(o.size)}}); }
export async function mailbox(env,actor,mailboxId,write=false) {
  const m=await one(env,`SELECT b.*, a.role FROM mailboxes b JOIN mailbox_members a ON b.id=a.mailbox_id WHERE b.id=? AND a.issuer=? AND a.subject=?`,mailboxId,actor.issuer,actor.subject);
  if(!m || (write && m.role==='read'))fail(404,'Mailbox not found');return m;
}
