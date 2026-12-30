# Webmail 独立测试部署指南

本仓库默认仍是原网关，**不自动开启新功能**。正式域的 MX、现有 OATDB 发件接口和 Resend 配置不要在初次测试时改动。以下命令只供确认后在自己的 Cloudflare 账户操作。测试独立 Worker、独立地址、独立 D1/R2、独立 Access 应用；`wrangler.webmail.example.toml` 为配置模板，示例 ID 不是实际资源。

## 1. 本地测试（不访问真实邮箱）

```bash
npm ci
npm test                  # Miniflare 内存 D1/R2 和模拟 Resend
npm run test:browser      # 本地 Chrome；非 macOS 设置 CHROME_PATH
npx wrangler deploy --dry-run --config wrangler.webmail.example.toml --outdir /tmp/webmail-build
```

`npm test` 检查 envelope 收件、MIME 中文、附件、权限、草稿、发送重试和实际 Worker JWT 验证。Chrome 测试使用实际 Wrangler 生产构建包，宽度 1440/375，不需要 Cloudflare 登录、不发送真实邮件。

## 2. 资源（独立测试账户/环境）

在 Cloudflare 控制台创建 D1 数据库 `webmail-test-db` 和 R2 Standard 私有 bucket `webmail-test-private`，不启用 R2 public/dev domain；或使用 CLI：

```bash
npx wrangler d1 create webmail-test-db
npx wrangler r2 bucket create webmail-test-private
cp wrangler.webmail.example.toml wrangler.webmail.local.toml
```

编辑 local 配置填实际 D1 ID、专用 Worker 名称、R2 bucket、已验证 Resend 测试 From 地址、Access Team Domain 与 AUD，保持 `workers_dev=false` 和 `keep_vars=true`。不要把真实密钥或 local 配置提交 Git。控制台部署同样可以通过 Worker Bindings 增加 `MAIL_DB`（D1）和 `MAIL_OBJECTS`（R2）、设置 `WEBMAIL_ENABLED=1` 并配置每 2 分钟 Cron Trigger；务必先应用 migration。使用 CLI 时显式指定配置和远端目标：

```bash
npx wrangler d1 migrations apply MAIL_DB --config wrangler.webmail.local.toml --remote
npx wrangler secret put RESEND_API_KEY --config wrangler.webmail.local.toml
# 如需独立测试旧 API：npx wrangler secret put CLIENT_TOKEN --config wrangler.webmail.local.toml
npx wrangler deploy --config wrangler.webmail.local.toml
```

测试地址的 Web Worker Custom Domain 与邮件收件域是不同概念。先为 Web hostname 配置 Cloudflare Zero Trust Access，只允许明确账户登录，再访问网站。未分配邮箱的用户会看到其自身 Access issuer 和 subject；这不是密钥，管理员用它添加 ACL。不要配置 Everyone/Bypass。若确需旧系统 API，Access 仅排除精确 `/api/legacy`；仍须 Client Token。新 `/api/mailboxes` 路径绝不能 bypass。

## 3. 管理员首次授权（在测试 D1 控制台执行）

例子只用占位值；ID 自己生成 UUID，邮箱使用已在 Resend 验证的测试发件域。只用 D1 console 或受控管理员 CLI 添加成员，不提供公开注册/自分配接口。

```sql
INSERT INTO mailboxes(id,address,display_name,inbound_enabled,outbound_enabled,created_at)
VALUES ('REPLACE_MAILBOX_UUID','support@test.example.org','Support',1,1,unixepoch()*1000);
INSERT INTO mailbox_members(mailbox_id,issuer,subject,role,created_at)
VALUES ('REPLACE_MAILBOX_UUID','https://TEAM.cloudflareaccess.com','REPLACE_ACCESS_SUBJECT','admin',unixepoch()*1000);
```

对第二个邮箱重复插入，不自动给同一身份授权。role: read 只看、write 读写发件、admin 读写（管理 ACL 当前仍通过控制台）。关闭 `outbound_enabled` 可停止该地址新出站；关闭 `inbound_enabled` 停止接收；授权解除删除指定成员关系即可，不删除邮件。已由供应商接收或在请求中的发送无法撤销。

## 4. 测试收件与回退

在 Email Routing 中为独立测试收件域/子域配置 MX。先检查现有域名 MX，不直接覆盖任何正在使用的邮件服务。为准确的 `support@test.example.org` 添加 Send to Worker 路由到测试 Worker；不设全域 catch-all。发送少量真实外部测试邮件（用户自行测试或明确授权后操作），等待 Cron 解析，确认 EML、中文、附件和回复。若需要保留原收件服务，可用现有服务转发到测试独立地址，但要检查 forwarded envelope/DMARC。Cloudflare 入站大小限制及 Free CPU 预算需要实际压力测试；失败解析保留 EML，不自动删信。

确认生产前必须完成：真实发件认证 SPF/DKIM/DMARC、收件源真实性和 DNS/MX、资源及计费限制、接收失败/恢复、发送幂等、权限撤销、R2/D1 备份与恢复、实际回复线程。生产迁移单独确认。在新 Worker 未通过真实测试前，不修改正式域 MX；先保持独立配置。退回原网关时可禁用 `WEBMAIL_ENABLED`，但先停用指向该 Worker 的 Email Routing，否则收件会返回暂时错误；保护已收到的 D1/R2 数据，不删除存储。

## 5. 安全加固与配额配置

使用 Webmail 前须应用 `0001_webmail.sql` **及** `0002_security.sql`；后一迁移只新增原子配额表和发送操作者列，不删除历史数据。如启用 `WEBMAIL_ENABLED=1`，D1 不可用时发信配额检查失败关闭；不开启 Webmail 的旧网关仍独立运行。客户端必须以 `application/json` 请求 `/api/legacy`，建议每一次业务事件增加固定 `Idempotency-Key`（新事件新 key；超时重试同一个 key、同一 payload）。

默认示例安全配额如下，按业务实际用量调整；D1 原子计数按固定时间窗口，窗口边界允许短时突发，不能取代 Cloudflare WAF 的入口保护。

| 变量 | 默认值 | 作用 |
|---|---:|---|
| MAIL_SEND_PER_MINUTE | 10 | 每操作者每分钟发信次数 |
| MAIL_MAILBOX_SEND_PER_MINUTE | 20 | 每邮箱每分钟发件 |
| MAIL_DAILY_RECIPIENT_LIMIT | 100 | 全网关每天外发收件人数（含旧 API，Webmail 启用时） |
| MAIL_WRITE_PER_MINUTE | 60 | 每操作者写操作/分钟 |
| MAIL_SEARCH_PER_MINUTE | 60 | 每操作者搜索/分钟 |
| MAIL_INBOUND_PER_DAY | 200 | 每邮箱入站邮件每日数量 |
| MAIL_INBOUND_MIB_PER_DAY | 100 | 每邮箱原件每日字节额度 MiB |
| MAIL_ACCOUNT_INBOUND_PER_DAY | 1000 | 全账户入口每日邮件数量 |
| MAIL_ACCOUNT_INBOUND_MIB_PER_DAY | 500 | 全账户每日原件 MiB |
| MAIL_DRAFT_MIB_PER_DAY | 200 | 每邮箱每日草稿新增对象 MiB |
| MAIL_ACCOUNT_DRAFT_MIB_PER_DAY | 500 | 全账户每日草稿新增对象 MiB |

旧独立网关（不启用 D1）仍须通过 Cloudflare 边缘限流；只允许 OATDB 服务器 IP 或 Access Service Token 访问 `/api/legacy`，保留 Client Token 二次鉴权。使用权限仅限发送域的 Resend API Key。Access 应用使用精确 AUD、限制信任人员、合理会话时长；不覆盖除 `/api/legacy` 之外的 Access 规则。D1/R2 每日配额不是总存储上限，须配置用量告警、备份和明确保留策略，未经确认不永久删除邮件。当前所有入站发件人均明确显示为未独立验证，禁用仅凭 MIME Message-ID/References 的自动合并；待独立真实 Cloudflare MX 测试并实现 RFC 8601 解析后才可以显示认证域对齐结果。

本地安全测试：`npm run test:security`。详见 [安全审计与整改记录](security-audit-20261229.md)。

## 6. GitHub 自动部署与私有配置

参见 [README 的部署说明](../README_zh.md#webmail-收发件部署d1--r2)。公开配置仅声明绑定名、Cron 和 `keep_vars = true`；私有 TOML 已被忽略，远程迁移应显式使用实际数据库 ID。推送前后验证生产绑定，运行时变量不能只配置在 Build 变量中。
