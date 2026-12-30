# Cloudflare Email Gateway (中文文档)

[English](./README.md) | [中文](#cloudflare-email-gateway-中文文档)

---

一个运行在 Cloudflare Workers 边缘节点的轻量级邮件发信网关。基于 **Resend API** 构建，支持通过自定义域名安全、快速地对外发送交易或通知邮件。写信页面会在 Worker 内校验 Cloudflare Access JWT，没有通过 Access 登录时不会渲染页面。

## ✨ 项目特性

- **超低延迟**：部署在 Cloudflare 全球边缘节点，响应极快。
- **安全鉴权**：写信页面和 `/api/send` 强制校验 Cloudflare Access JWT；旧版 JSON API 仍支持 Client Token。
- **配置分离**：完全通过环境变量控制发信人身份，代码无任何硬编码，方便开源复用。
- **写信页面**：访问绑定到 Worker 的自定义域名即可打开类似邮件系统的发信界面，并交给 Cloudflare Access 保护。
- **全栈通用**：支持多个收件人、Cc、Bcc、Reply-To、富文本、纯文本 fallback 和附件。

---

## ⚙️ ☁️ 云端环境变量配置

代码成功部署到 Cloudflare Workers 后，需要在后台的 **设置 → 运行时变量和密钥 → 生产**（不是构建变量） 中配置以下变量：

| 变量名               | 类型                | 说明                                                                                |
| :------------------- | :------------------ | :---------------------------------------------------------------------------------- |
| `RESEND_API_KEY`     | **Secret (加密)**   | 填写从 Resend 后台申请的 API 密钥。                                                 |
| `CLIENT_TOKEN`       | **Secret (加密)**   | 可选。旧版 `POST /api/legacy` API 使用的 Bearer 鉴权令牌；Access 保护的写信页面不需要填写它。 |
| `FROM_EMAIL`         | **Variable (文本)** | 你的发信人展示文本与真实邮箱（例如：`通知机器人 <i@mydomain.com>`）。               |
| `ACCESS_TEAM_DOMAIN` | **Variable (文本)** | 你的 Access team 域名，例如 `https://<team>.cloudflareaccess.com`。                 |
| `ACCESS_AUD`         | **Variable (文本)** | Zero Trust Access 应用的 **Application Audience (AUD) Tag**。                       |

---

## 📨 写信页面

部署完成后，在浏览器中打开绑定到 Worker 的自定义域名：

```text
https://email.example.com/
```

这里会显示一个类似邮件系统的写信页面，用于手动输入邮箱并发送邮件。当前页面支持：

- 多个收件人，输入后会以标签形式展示。
- Cc、Bcc，以及可选 Reply-To。
- 主题和富文本正文编辑。
- 常用格式操作：标题、加粗、斜体、下划线、删除线、列表、缩进、对齐、文字颜色、背景高亮、链接、撤销、重做、清除格式。
- 自动生成纯文本 fallback，提升不同邮件客户端的兼容性。
- 附件上传，页面侧限制附件总大小不超过 10 MB。

请在 Cloudflare Zero Trust 中为这个自定义域名配置 Access 应用。页面会提交到同一个 Worker 的 `POST /api/send`，用户只需要通过 Access 登录，不需要输入 `CLIENT_TOKEN`。

推荐的 Access 配置方式：

1. 进入 **Zero Trust -> Access controls -> Applications**。
2. 创建 **Self-hosted** 应用，并添加 Public hostname，例如 `email.luojie.dev`。
3. 在策略中只允许可信用户、用户组或邮箱域名访问，不要使用 Everyone 或 Bypass。
4. 在应用的 Additional settings 中复制 **Application Audience (AUD) Tag**，填入 Worker 变量 `ACCESS_AUD`。
5. 将你的 Access team 域名填入 Worker 变量 `ACCESS_TEAM_DOMAIN`，格式类似 `https://<team>.cloudflareaccess.com`。
6. Worker 继续配置 `RESEND_API_KEY` 和 `FROM_EMAIL`；如果只使用写信页面，可以不配置 `CLIENT_TOKEN`。

`wrangler.toml` 已设置 `workers_dev = false`，避免默认的 `*.workers.dev` 地址绕过自定义域名上的 Access 应用。

---

## 🔀 路由说明

| 路由        | 方法   | 用途                                      | 鉴权方式                                                                                                                     |
| :---------- | :----- | :---------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------- |
| `/`         | `GET`  | 打开写信页面。                            | Worker 内校验 Cloudflare Access JWT。                                                                                        |
| `/api/send` | `POST` | 写信页面提交发信请求。                    | Worker 内校验 Cloudflare Access JWT，不使用 `CLIENT_TOKEN`。                                                                 |
| `/`         | `POST` | 兼容旧版 JSON API 调用。                  | **必须配置 `CLIENT_TOKEN`**，需要 `Authorization: Bearer <CLIENT_TOKEN>`。未配置 `CLIENT_TOKEN` 时返回 `404`，该端点被禁用。 |
| `/health`   | `GET`  | 存活探针，返回 `{ ok: true, ts: <ms> }`。 | 无鉴权，供 Cloudflare/外部监控探测。                                                                                         |

> ⚠️ **安全说明**：旧版本在未配置 `CLIENT_TOKEN` 时，`POST /` 会跳过鉴权，可能被滥用为开放中继。当前版本已修复——未配置 `CLIENT_TOKEN` 时该端点返回 `404`。

## 🛡️ 安全机制

- **JWT email 只信 JWT**：发件人身份仅从 Access JWT 的 `email` claim 读取，不再 fallback 到 `Cf-Access-Authenticated-User-Email` 请求头（避免伪造）。
- **Subject 头注入防护**：Subject 中的 CR/LF 及控制字符会被替换为空格，并限制总字节数不超 998 字节。
- **附件大小重算**：附件大小按 base64 内容实际解码字节数计算，不再信任客户端传入的 `size` 字段，避免绕过 10 MB 限制。
- **CLIENT_TOKEN 恒定时间比较**：规避时序攻击。
- **速率限制**：传统网关在读请求前执行每 isolate 10 次/分钟的尽力限流；Webmail 模式用 D1 原子计数限制帐号、邮箱与全局收件人数，传统独立模式建议同时配置 Cloudflare 边缘限流。
- **审计日志**：仅记录发送状态及供应商 ID；Webmail 在私有 D1 记录操作者，不记录正文、主题、收件人到应用日志。
- **Resend 非 JSON 响应容错**：Resend 返回 502/HTML 时不再崩溃，返回可读错误信息。
- **Resend 请求超时**：对 Resend 的请求加 15s 超时，避免下游慢响应拖垮 Worker，超时返回 `502`。
- **同源限制**：网页发件必须是同源 JSON 请求，不启用通配 CORS；旧 Client Token 接口用于服务器之间调用。
- **健康检查**：`GET /health` 不鉴权返回存活状态，便于 Cloudflare/外部监控。
- **附件文件名安全化**：附件文件名会剥离路径分隔符与控制字符，防止路径穿越或非法文件名进入下游。
- **邮箱地址严格校验**：`isValidEmail` 改用 RFC 风格正则，限制长度、禁止首尾点与连续点，挡住明显的脏数据。
- **链接协议白名单**：写信页“插入链接”改为自定义弹窗，仅允许 `http`/`https`/`mailto`，拒绝 `javascript:`/`data:` 等可被用于 XSS 的危险协议。
- **rate-limit bucket 清理**：长时间运行的 isolate 会清理过期计数桶，避免陈旧 key 累积内存。
- **HTML 正文清理**：使用 HTML 解析器及标签、属性、协议和样式白名单。Webmail 入站正文只作为文本渲染。
- **安全响应头**：compose 页加 `X-Content-Type-Options: nosniff` 与 `Referrer-Policy: no-referrer`。
- **Ctrl/Cmd+Enter 发送**：写信页支持快捷键提交。
- **附件拖拽上传**：附件区支持拖拽文件添加。
- **前后端邮箱校验一致**：前端 `isValidEmail` 与后端同步为 RFC 风格严格校验。
- **CSP + nonce**：compose 页加 `Content-Security-Policy`，内联 style/script 用每次请求随机 `nonce` 授权，`default-src 'none'` 阻止任何外部资源加载与注入。
- **/health 上游探测**：公开 `/health` 仅存活检查；`GET /health?upstream=1` 必须有有效 Access 登录，Webmail 模式还需发件权限。
- **防重复提交**：前端 submit 加 `isSending` 重入守卫，避免 Ctrl+Enter 快连按或双击发送多封。
- **前端 fetch 超时**：前端发信请求加 20s `AbortController` 超时，超时返回可读提示。
- **链接自动补 https**：插入链接弹窗中输入 `example.com` 会自动补全为 `https://example.com`，无需手动输协议。
- **收件人去重**：chip 添加改为大小写不敏感去重，避免重复收件人。

---

## 🚀 API 调用示例

旧版 token API 已迁移到 `POST /api/legacy`（从 `POST /` 拆出，便于在 Cloudflare Access 中单独放行该路径，不会暴露写信页）：

- **请求地址 (URL):** `https://email.example.com/api/legacy`
- **请求头 (Headers):**
  - `Content-Type: application/json`
  - `Authorization: Bearer <你配置的 CLIENT_TOKEN>`

- **请求体 (Body JSON):**

```json
{
  "to": "target_user@gmail.com",
  "subject": "系统报警通知",
  "text": "服务器运行状态正常。",
  "html": "<h1>系统通知</h1><p>服务器运行状态<strong>正常</strong>。</p>"
}
```

> ℹ️ 想从 Cloudflare Access 外部调用，需在 Access 应用里给 `/api/legacy` 加**路径排除**，或签发 **Service Token** 并附带 `CF-Access-Client-Id` / `CF-Access-Client-Secret` 请求头。否则请求会被 302 重定向到登录页。


## 可选 Webmail v2

默认保持原发件网关；可选 Webmail 支持 Cloudflare Email Routing 收件、私有 R2、D1 邮件索引、收件箱、草稿和 Resend 发件。参见 [设计文档](docs/webmail-design.md) 和 [独立测试部署指南](docs/webmail-deployment.md)。真实测试完成之前不要修改正式域名 MX。


## Webmail 收发件部署（D1 + R2）

### 1. 准备本地私有配置

```bash
git clone https://github.com/yukaiquan/cloudflare-resend-email-gateway.git
cd cloudflare-resend-email-gateway
npm ci
npx wrangler login
cp -n wrangler.webmail.example.toml wrangler.webmail.local.toml
```

在 Cloudflare 创建或复用 D1 数据库、私有 R2 存储桶。编辑 **`wrangler.webmail.local.toml`**：

- `name`：填写目标 Worker 的准确名称。模板默认是独立测试 Worker；更新原有生产 Worker 时改为其实际名称。
- `database_name`、`database_id`：填实际 D1 名称及 ID。
- `bucket_name`：填实际 R2 桶名称。
- 保留 `keep_vars = true`、`workers_dev = false`、绑定名 `MAIL_DB`、`MAIL_OBJECTS` 和每两分钟一次的 Cron。新安装先不要开启 Webmail，完成存储、迁移和鉴权配置后再开启。

本地 TOML 已在 `.gitignore` 中，不会被正常 Git 提交或推送；不要使用 `git add -f` 强制添加。Resend API Key、Client Token 只配置在 Worker 运行时密钥中，不写入任何 TOML。提交前可核对：

```bash
git check-ignore -v wrangler.webmail.local.toml
git ls-files -- wrangler.webmail.local.toml # 应无输出
```

### 2. 初始化数据库并部署

先确认 local 配置指向预期数据库。需要执行全部迁移（`0001_webmail.sql` 和 `0002_security.sql`），已执行的迁移不会重复执行。

```bash
npx wrangler d1 migrations list MAIL_DB --config wrangler.webmail.local.toml --remote
npx wrangler d1 migrations apply MAIL_DB --config wrangler.webmail.local.toml --remote
npm test
npm run test:security
npm run test:browser
npx wrangler deploy --dry-run --config wrangler.webmail.local.toml
npx wrangler deploy --config wrangler.webmail.local.toml
```

Chrome 测试使用实际 Wrangler 生产构建包及模拟鉴权、邮件数据，不会真实发信。Chrome 路径不同可设置 `CHROME_PATH`。

### 3. Cloudflare 控制台运行时配置

进入 **Workers 和 Pages → 对应 Worker → 设置 → 运行时变量和密钥 → 生产**，添加或保留：

| 名称 | 类型 | 值 |
|---|---|---|
| `ACCESS_TEAM_DOMAIN` | 变量 | Zero Trust 团队域名 `https://<team>.cloudflareaccess.com` |
| `ACCESS_AUD` | 变量 | Webmail 对应 Access 应用的 Audience Tag |
| `FROM_EMAIL` | 变量 | Resend 已验证发件地址，如 `Support <support@example.com>` |
| `RESEND_API_KEY` | 密钥 | Resend 发件 API Key |
| `CLIENT_TOKEN` | 密钥 | 仅旧版 API 使用 |
| `WEBMAIL_ENABLED` | 变量 | 迁移和存储绑定就绪后设为 `1` |

**构建变量与运行时变量不同**，仅配置在「构建 → 变量和机密」会导致 Worker 无法读取 Access 配置。检查绑定 `MAIL_DB`（D1）、`MAIL_OBJECTS`（R2），以及 Cron `*/2 * * * *`。Webmail 自定义域名必须用 Zero Trust Access 保护，仅允许指定用户登录；R2 不开启公开访问。

### 4. 分配邮箱并配置收件

登录网站。如果显示未分配邮箱，页面会显示当前用户的 Access issuer 和 subject。在目标 D1 的控制台执行以下 SQL（替换示例值，已有记录不要重复插入）：

```sql
INSERT INTO mailboxes(id,address,display_name,inbound_enabled,outbound_enabled,created_at)
VALUES ('support','support@example.com','Support',1,1,unixepoch()*1000);
INSERT INTO mailbox_members(mailbox_id,issuer,subject,role,created_at)
VALUES ('support','https://TEAM.cloudflareaccess.com','ACCESS_SUBJECT','admin',unixepoch()*1000);
```

发件地址应已通过 Resend 验证。进入 **Email Routing → 路由规则**，为准确的收件地址添加「发送到 Worker」并选中目标 Worker。优先用独立测试域名/子域，不要直接覆盖正在使用的邮件服务的 MX 记录。测试收件、附件、回复和发送状态。详见 [完整部署与回退指南](docs/webmail-deployment.md)。

### 5. 后续 GitHub 自动部署

公开仓库的 `wrangler.toml` 只声明 `keep_vars = true`、两个绑定名及 Cron，不写实际资源 ID、桶名或密钥。Wrangler 4.45+ [支持按绑定名复用 Worker 已绑定的资源](https://developers.cloudflare.com/changelog/post/2025-10-24-automatic-resource-provisioning/)，首次部署可能自动创建资源。现有 Worker 推送前后均应确认 D1/R2 指向正确的资源；若异常创建了新资源，先恢复正确绑定和迁移状态，再启用 Webmail。

GitHub 自动构建的部署命令可继续使用 `npx wrangler deploy`。本地私有文件只在显式指定 `--config wrangler.webmail.local.toml` 时生效。若需严格固定资源 ID，可以关闭自动生产部署、改为本地显式配置部署，或将私有配置放入受保护的 Cloudflare 构建密钥并在构建时生成文件，不能将其公开提交。远端数据库迁移务必使用包含实际 D1 ID 的本地配置，不依赖自动绑定。运行时密钥仍留在 Cloudflare。
