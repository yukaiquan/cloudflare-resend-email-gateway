# Cloudflare Email Gateway

[English](#english) | [中文](./README_zh.md)

---

## English

A secure, lightweight serverless email gateway running on Cloudflare Workers, powered by the **Resend API**. It allows you to send transactional and notification emails via your custom domains safely and quickly. The compose page validates Cloudflare Access JWTs inside the Worker, so the page is not rendered unless Access authentication has passed.

### ✨ Features

- **Ultra-low Latency**: Powered by Cloudflare's global edge network.
- **Secure Authentication**: The compose page and `/api/send` require a valid Cloudflare Access JWT; the legacy JSON API can still use a Client Token.
- **Environment Driven**: Fully decoupled configuration via environment variables—no hardcoded emails.
- **Mail Composer UI**: Visit the custom Worker domain to send email from a webmail-like compose page protected by Cloudflare Access.
- **Rich Format Support**: Supports multiple recipients, Cc, Bcc, Reply-To, rich text, plain text fallback, and attachments.

### ⚙️ Environment Variables Configuration

After deploying to Cloudflare Workers, configure the following variables in **Settings → Runtime variables and secrets → Production** (not Build variables):

| Variable             | Type         | Description                                                                                                                      |
| :------------------- | :----------- | :------------------------------------------------------------------------------------------------------------------------------- |
| `RESEND_API_KEY`     | **Secret**   | Your API Key generated from the Resend dashboard.                                                                                |
| `CLIENT_TOKEN`       | **Secret**   | Optional. A secure random token used to authenticate the legacy `POST /api/legacy` API. The Access-protected compose page does not use it. |
| `FROM_EMAIL`         | **Variable** | The sender identity (e.g., `Notification <i@yourdomain.com>`).                                                                   |
| `ACCESS_TEAM_DOMAIN` | **Variable** | Your Access team domain, for example `https://<team>.cloudflareaccess.com`.                                                      |
| `ACCESS_AUD`         | **Variable** | The **Application Audience (AUD) Tag** from your Zero Trust Access application.                                                  |

### 📨 Compose Page

After deployment, open the custom domain routed to this Worker:

```text
https://email.example.com/
```

This opens a webmail-like compose page for manually sending email. It supports:

- Multiple recipients with tag-style input.
- Cc, Bcc, and optional Reply-To.
- Subject and rich text body editing.
- Common formatting actions: headings, bold, italic, underline, strikethrough, lists, indentation, alignment, text color, highlight color, links, undo, redo, and clear formatting.
- Plain text fallback generated from the message body.
- Attachments, with a 10 MB total attachment limit in the UI.

Protect the custom domain with a Cloudflare Access application. The compose page sends through the same Worker at `POST /api/send`, so users only sign in with Access and do not need to enter `CLIENT_TOKEN`.

Recommended Access setup:

1. Go to **Zero Trust -> Access controls -> Applications**.
2. Create a **Self-hosted** application and add the public hostname, for example `email.luojie.dev`.
3. Allow only trusted users, groups, or email domains. Do not use Everyone or Bypass for this app.
4. Copy the **Application Audience (AUD) Tag** from the app's Additional settings into the Worker variable `ACCESS_AUD`.
5. Set `ACCESS_TEAM_DOMAIN` to your Access team domain, for example `https://<team>.cloudflareaccess.com`.
6. Keep `RESEND_API_KEY` and `FROM_EMAIL` configured on the Worker. Leave `CLIENT_TOKEN` unset if you only use the compose page.

`wrangler.toml` sets `workers_dev = false` so the default `*.workers.dev` URL cannot bypass the Access application on your custom domain.

### 🔀 Routes

| Route       | Method | Purpose                                   | Authentication                                                                                                                                                 |
| :---------- | :----- | :---------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------- | --- | --------- | ----- | ------------------------------------------------- | ------------------------------------------------------ |
| `/`         | `GET`  | Opens the compose page.                   | Worker validates the Cloudflare Access JWT.                                                                                                                    |
| `/api/send` | `POST` | Used by the compose page to send email.   | Worker validates the Cloudflare Access JWT; no `CLIENT_TOKEN`.                                                                                                 |
| `/`         | `POST` | Legacy JSON API for programmatic sending. | **Requires `CLIENT_TOKEN` to be configured**; uses `Authorization: Bearer <CLIENT_TOKEN>`. Returns `404` when `CLIENT_TOKEN` is unset, disabling the endpoint. |     | `/health` | `GET` | Liveness probe, returns `{ ok: true, ts: <ms> }`. | No authentication; for Cloudflare/external monitoring. |

> ⚠️ **Security note**: Previous versions skipped authentication on `POST /` when `CLIENT_TOKEN` was unset, allowing open-relay abuse. This has been fixed — the endpoint now returns `404` when `CLIENT_TOKEN` is not configured.

## 🛡️ Security Mechanisms

- **JWT-only email**: The sender identity is read solely from the Access JWT `email` claim, never from the `Cf-Access-Authenticated-User-Email` request header (which can be forged).
- **Subject header injection protection**: CR/LF and control characters in the subject are replaced with spaces, and the total byte length is capped at 998.
- **Attachment size recomputation**: Attachment size is computed from the actual decoded base64 bytes, ignoring the client-supplied `size` field, preventing the 10 MB limit from being bypassed.
- **Constant-time `CLIENT_TOKEN` comparison**: Mitigates timing attacks.
- **Rate limiting**: the standalone gateway applies a best-effort 10/minute per-isolate limit before request parsing. Webmail mode uses atomic D1 per-actor, per-mailbox and account recipient budgets; configure edge limits for the standalone gateway.
- **Audit logging**: minimal send status and provider ID; Webmail records authenticated sender actor in private D1. No message content, subject, or recipient in application logs.
- **Resend non-JSON response handling**: When Resend returns a 502/HTML body, the Worker no longer crashes and instead returns a readable error.
- **Resend request timeout**: Requests to Resend have a 15s timeout to prevent slow upstream responses from holding the Worker; timeouts return `502`.
- **Same-origin**: browser sending enforces same-origin JSON requests. No wildcard CORS. Legacy Client Token API is intended for server-to-server use.
- **Health check**: `GET /health` returns liveness without authentication, for Cloudflare/external monitoring.
- **Attachment filename sanitization**: Filenames have path separators and control characters stripped to prevent path traversal and invalid filenames reaching downstream.
- **Stricter email validation**: `isValidEmail` uses an RFC-style regex with length limits, no leading/trailing dots, and no consecutive dots to reject obviously bad data.
- **Link protocol allowlist**: The compose page's insert-link dialog only allows `http`/`https`/`mailto`, rejecting `javascript:`/`data:` and similar XSS-prone protocols.
- **Rate-limit bucket cleanup**: Long-running isolates evict expired counter buckets to avoid stale-key memory accumulation.
- **HTML body sanitization**: parser-based tag, attribute, URL and style allowlists. Incoming Webmail content is rendered as text, not arbitrary HTML.
- **Security response headers**: The compose page adds `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
- **Ctrl/Cmd+Enter to send**: The compose page supports keyboard shortcut submission.
- **Attachment drag-and-drop**: The attachment area supports dragging files in.
- **Consistent email validation**: The frontend `isValidEmail` matches the backend RFC-style strict validation.
- **CSP + nonce**: The compose page sets `Content-Security-Policy`; inline style/script are authorized via a per-request random `nonce`, and `default-src 'none'` blocks any external resource loading or injection.
- **/health upstream probe**: public `/health` is liveness only; `GET /health?upstream=1` requires a valid Access login and, in Webmail mode, sending authorization.
- **Duplicate-submit guard**: The frontend submit handler uses an `isSending` reentrancy guard to prevent double sends from rapid Ctrl+Enter or double-click.
- **Frontend fetch timeout**: The frontend send request has a 20s `AbortController` timeout with a readable message on timeout.
- **Link auto-https**: In the insert-link dialog, typing `example.com` is automatically promoted to `https://example.com` without manually entering the protocol.
- **Recipient deduplication**: Chip insertion is case-insensitively deduplicated to avoid duplicate recipients.

### 🚀 API Usage

The legacy token API is available at `POST /api/legacy` (moved from `POST /` to allow Cloudflare Access to bypass this path without exposing the compose page):

- **URL:** `https://email.example.com/api/legacy`
- **Headers:**
  - `Content-Type: application/json`
  - `Authorization: Bearer <YOUR_CLIENT_TOKEN>`

- **Body Example (JSON):**

```json
{
  "to": "target_user@gmail.com",
  "subject": "System Alert",
  "text": "The server is running smoothly.",
  "html": "<h1>System Alert</h1><p>The server is running <strong>smoothly</strong>.</p>"
}
```

> ℹ️ To use this from outside Cloudflare Access, add a **path exclusion** for `/api/legacy` in your Access application, or issue a **Service Token** and send `CF-Access-Client-Id` / `CF-Access-Client-Secret` headers. Without bypassing Access, requests are 302-redirected to the login page.


## Optional Webmail v2

The existing send-only gateway remains the default. An optional Webmail mode supports Cloudflare Email Routing, private R2, D1 mailboxes, inbox, drafts and Resend sending. See [design](docs/webmail-design.md) and [isolated deployment guide](docs/webmail-deployment.md). Do not change existing MX records before end-to-end tests.


## Deploy Webmail (D1 + R2)

### 1. Prepare your private configuration

```bash
git clone https://github.com/yukaiquan/cloudflare-resend-email-gateway.git
cd cloudflare-resend-email-gateway
npm ci
npx wrangler login
cp -n wrangler.webmail.example.toml wrangler.webmail.local.toml
```

In Cloudflare, create a D1 database and private R2 bucket, or reuse your existing ones. Edit **`wrangler.webmail.local.toml`**: set `name` to the exact Worker name (the example is a separate test Worker), `database_name`, `database_id`, and `bucket_name` to the intended resources. Keep `keep_vars = true`, `workers_dev = false`, `MAIL_DB`, `MAIL_OBJECTS`, and the two-minute Cron schedule. For a new installation, leave `WEBMAIL_ENABLED` off until storage, access and schema are ready.

The local TOML is ignored by Git; never force-add it. Keep `RESEND_API_KEY` and `CLIENT_TOKEN` out of all TOML files and Git. Check before committing:

```bash
git check-ignore -v wrangler.webmail.local.toml
git ls-files -- wrangler.webmail.local.toml # must produce no output
```

### 2. Initialize the database and deploy

Confirm the local configuration points to the desired database first. Both migrations are required; Wrangler tracks which have already been applied.

```bash
npx wrangler d1 migrations list MAIL_DB --config wrangler.webmail.local.toml --remote
npx wrangler d1 migrations apply MAIL_DB --config wrangler.webmail.local.toml --remote
npm test
npm run test:security
npm run test:browser
npx wrangler deploy --dry-run --config wrangler.webmail.local.toml
npx wrangler deploy --config wrangler.webmail.local.toml
```

The browser test exercises the actual Wrangler production bundle with synthetic mail and Access identities; set `CHROME_PATH` if Chrome is installed elsewhere. No real email is sent by the tests.

### 3. Configure the Worker runtime

In **Workers & Pages → your Worker → Settings → Runtime variables and secrets → Production**, add or retain:

| Name | Type | Value |
|---|---|---|
| `ACCESS_TEAM_DOMAIN` | Variable | Zero Trust team URL (`https://<team>.cloudflareaccess.com`) |
| `ACCESS_AUD` | Variable | Audience tag of the Access application protecting the Webmail hostname |
| `FROM_EMAIL` | Variable | Verified Resend sender, e.g. `Support <support@example.com>` |
| `RESEND_API_KEY` | Secret | Resend send API key |
| `CLIENT_TOKEN` | Secret | Only needed by the legacy API |
| `WEBMAIL_ENABLED` | Variable | `1` once the schema and bindings are ready |

Cloudflare Build variables are **not** Worker runtime bindings. Bind `MAIL_DB` to the selected D1 and `MAIL_OBJECTS` to the private R2 bucket; check Cron `*/2 * * * *`. Use a custom hostname protected by a specific Zero Trust Access allow policy, not public bypass. Do not enable R2 public access.

### 4. Assign mailboxes and enable incoming mail

Open Webmail after login. If no mailbox is assigned, the page displays your own Access issuer and subject. In the selected D1 console, create a mailbox and assign that exact identity (replace the following placeholders; do not insert duplicates):

```sql
INSERT INTO mailboxes(id,address,display_name,inbound_enabled,outbound_enabled,created_at)
VALUES ('support','support@example.com','Support',1,1,unixepoch()*1000);
INSERT INTO mailbox_members(mailbox_id,issuer,subject,role,created_at)
VALUES ('support','https://TEAM.cloudflareaccess.com','ACCESS_SUBJECT','admin',unixepoch()*1000);
```

The address must be authorized by Resend for outgoing mail. In **Email Routing → Routing rules**, choose the exact recipient address and action **Send to a Worker**, select this Worker. Test on an independent domain/subdomain first; do not overwrite MX records for an existing mail service. Refresh Webmail after a test message, verify receipt and reply. See the [full deployment and rollback guide](docs/webmail-deployment.md).

### 5. Subsequent GitHub automatic deployments

The public `wrangler.toml` declares `keep_vars = true`, the two binding names and Cron, without actual resource IDs or secrets. Wrangler 4.45+ [reuses existing bindings by name](https://developers.cloudflare.com/changelog/post/2025-10-24-automatic-resource-provisioning/). First-time deployments may provision new resources. For your existing Worker, verify both bindings are correct before pushing and again after deployment; if a resource is newly provisioned unexpectedly, do not enable Webmail until the intended bindings and schema are restored. The production Git build deploy command can remain `npx wrangler deploy`. The ignored local configuration is only used when you explicitly pass `--config wrangler.webmail.local.toml`.

For strict resource pinning, disable automatic production deployments or provide the private config as a protected Cloudflare Build secret and reconstruct the file during build; do not publish it. Do not use the default `wrangler.toml` to migrate a remote database by binding name: use the private configuration with the exact D1 ID. Production secrets remain in the runtime settings. If Access is not configured, first check the runtime variables, not the Build variables.
