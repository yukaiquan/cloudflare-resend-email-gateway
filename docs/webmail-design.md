# Cloudflare Webmail v2 设计

目标：把已有的 Cloudflare Resend Email Gateway 扩展为独立、轻量、可持续维护的网页邮箱。首版用于个人或小团队域名邮箱，不实现 SMTP/IMAP/POP 客户端服务，也不引入本地服务器、AI 写信、外部邮箱同步或新的账户密码系统。

## 1. 架构及兼容性

```text
Internet SMTP
    -> Cloudflare Email Routing (精确收件地址)
    -> Worker.email(message, env, ctx)
        -> 私有 R2：完整原始 EML
        -> D1：接收记录、持久化解析任务
        -> 分批解析 Worker / Cron：正文、附件及邮件索引

Browser -> Cloudflare Access -> Worker.fetch
        -> Mailbox ACL -> D1 / private R2
        -> Outbox -> Resend API -> Internet SMTP

OATDB / existing app -> POST /api/legacy + CLIENT_TOKEN -> Resend API
```

现有 `index.js` 确认只导出 `fetch`，`GET /` 展示写信页，`POST /api/send` 校验 Access JWT，`POST /api/legacy` 校验 Client Token 后发送，`FROM_EMAIL` 固定。保留这两个发件接口的现有请求字段、返回协议及鉴权；`GET /` 在 WEBMAIL_ENABLED=1 且绑定完整时展示邮箱，禁用时仍展示现有写信页。原写信界面可保留 `/compose`。旧 API 不因 D1/R2 故障而失效；系统通知单独显示最小化的发送活动（不保存验证码、重置链接、邮件正文或收件人明文作为默认日志）。不改 OATDB 调用方。

## 2. 页面布局与交互

采用 Gmail/Outlook 熟悉的三栏，尽量简单，避免卡片堆叠。桌面左栏约 216px，中间约 340–400px，可拖动或自适应，阅读区使用剩余宽度；窗口较窄时转为文件夹抽屉 → 列表 → 阅读页，手机提供返回按钮。独立的写信弹窗可最小化，手机全屏；原富文本工具栏和附件操作复用。视觉上保持现有项目风格，统一字号、紧凑列表、清晰选中状态。

```text
┌──────────────────────────────────────────────────────────────────┐
│ Mail   [邮箱地址 ▼]    [搜索邮件 …                  ] [刷新] [账户] │
├──────────────┬─────────────────────┬─────────────────────────────┤
│ + 写邮件      │ 收件箱     未读 筛选  │ Re: Oat germplasm inquiry   │
│ 收件箱   3    │ □ Alice    10:42    │ 来源地址、时间、收件地址      │
│ 已发送        │   Data availability │ [回复] [回复全部] [转发]     │
│ 草稿     1    │   请问……            │ [归档] [标记未读] [移至垃圾]  │
│ 星标          │ □ Bob      昨天      │                             │
│ 已归档        │   Oat database      │ 邮件会话 / 正文              │
│ 垃圾邮件      │                     │                             │
│ 已删除        │                     │ 附件：filename.pdf [下载]    │
└──────────────┴─────────────────────┴─────────────────────────────┘
```

首页默认收件箱，未读加粗、时间从新到旧、附件图标、星标；列表选中不跳页。支持单选/多选归档或标记、键盘 Tab/Enter 操作、读取状态错误后可重试、邮件列表单独滚动，阅读区正文范围内换行。搜索先限定已授权邮箱的发件人、收件人、主题、摘要和日期，支持分页；后续再考虑全文索引。会话按受约束的 Message-ID / In-Reply-To / References 归并，不仅凭同名主题。默认不加载外部图片，用户可选择加载但需提示可能暴露访问行为。回复引用原邮件摘要，允许修改，绝不自动发送。垃圾邮件支持人工恢复，不自动删除。

## 3. 数据和权限

D1 核心表：mailboxes（真实邮件地址及启用状态）、mailbox_members（验证身份对应收件箱的 read/write/admin 权限）、threads、messages（收件/发件/草稿状态、主题、索引、方向、时间、未读、星标、R2 key、外部发送 ID 等）、attachments、ingress（接收与解析状态）、outbox（发件幂等及恢复状态）。完整字段草案见 `webmail-schema-draft.sql`。

- 邮箱地址严格使用 SMTP envelope `message.to` 控制路由；不能使用可伪造的 To/Cc header 当权限条件。地址仅从已配置的精确白名单解析，禁用 catch-all。多个可收件地址可共享操作人员，但数据按 mailbox 隔离，列表、搜索、附件、导出、标记、发送均校验 ACL。禁止客户端提交任意 From；从允许发件的已验证邮箱身份生成。首位管理员通过明确的部署配置或管理员 CLI 授权，不允许登录后自动分配邮箱。
- Access 校验 JWT `iss`/`aud`/`exp`/`sub`；授权使用稳定 `issuer + subject`，邮箱 claim 仅作显示。每请求复查启用状态及权限；不要将客户端可设置的 Access 邮箱头直接当授权。Client Token 仅允许旧发件 API，不可访问邮箱数据，Access bypass 只允许旧路径或独立签名 webhook（若后续启用）。
- R2 bucket 不开启公开访问，不使用 `r2.dev`，对象键由服务器生成，按邮箱和消息隔离。R2 保存原始 EML、解析后的正文（纯文本、清理后的 HTML 或保留原 HTML 仅作原始内容）、附件和可选已发送附件。D1 存储小型可查询字段，不放大附件或超长正文；有界列和分页。下载只接受数据库附件 ID；服务器查权限并设置安全文件名、`Content-Disposition: attachment`、`nosniff`、`Cache-Control: private, no-store`；不能直接把整个 R2 key 交给客户端。
- 入站邮件是非信任数据：默认纯文本；富文本必须严格 allowlist 清理后放入独立 sandbox iframe（无脚本、无同源权限、无外部资源、不允许表单/导航），附件不内联执行。SVG/HTML/JS/宏文档强制下载，不声称有病毒扫描。发件人显示名、主题与文件名必须通过文本节点转义。防止钓鱼，Authentication-Results 仅信任 Cloudflare 可验证来源标记，否则显示未知。用户邮件、认证数据、内容、附件及凭据禁止写入 Worker 应用日志。旧版目前记录主题和收件人，进入 v2 时改为 request ID/状态/有限匿名信息。
- UI/API 均 `private, no-store`，禁用 Edge Cache/Service Worker 持久化邮件；同源 API 不沿用通配 CORS。写接口拒绝跨站请求，校验 Origin 和 CSRF token，参数化 SQL、分页上限、请求体/附件/邮件数量限制；邮件正文不被当作操作指令。无权限访问用一致的 404/403；撤销成员权限立即生效。

## 4. 可靠收件与发信

收件：
1. 校验真实 envelope recipient、地址允许状态、`rawSize`；上游 Cloudflare 限制 25 MiB，应用配置不超过上游上限。未知/关闭地址永久拒绝，存储暂时不可用抛出异常，让 SMTP 发送端按 4xx 重试。
2. 建立 D1 ingest pending 行，生成专用 R2 key；直接存原始邮件流，确认对象大小与状态；将 D1 状态更新为 `stored` 才允许 handler 正常结束。D1/R2 不是跨服务事务，因此留存 pending/stored 状态并提供定期恢复孤立对象的流程，不能仅 `ctx.waitUntil` 就宣称邮件已收妥。
3. 待解析任务按时间/状态建立索引，队列或定时恢复以 lease + 原子条件更新防止重复处理；首版以 D1 持久化任务与 Cron 为兜底，按小批次执行。成熟 MIME 解析库处理 multipart、encoded-word、charset、inline CID、embedded messages；限制解码体积、part 数、递归深度，解析失败仍保留原始 EML，显示错误并允许人工下载与重试。原始邮件接收成功先于完整渲染，降低 Free CPU 超限风险，实际 25 MiB 测试与 D1/R2 失败注入是上线门槛。
4. D1 batch 把索引、线程、附件引用、ingress 完成状态原子提交；R2 附件对象使用可重复定位的 key，重试不创建重复对象。重复检测必须按 mailbox 和稳定内容证据（可信重试标识若存在；否则规范化 Message-ID + envelope + 解码后正文/附件摘要），不可散列 `message.raw` 或单用 Message-ID 作永久唯一键；同 ID 不同内容不能覆盖。无可靠稳定标识时宁可暂存可能重复的邮件后人工合并，不丢失合法独立信件。

发件：
1. UI 草稿保存在 D1 + 私有 R2（非共享浏览器 localStorage）；发送前由 ACL 确认发件地址，锁定不可变 payload 与 UUID 幂等请求键，写入 outbox 并将状态变为 pending。相同请求的重试使用相同 Resend `Idempotency-Key`，payload 变化须新请求。
2. Resend 返回成功仅代表已接受，不代表投递成功，保留 provider ID 并移到 Sent，显示 Accepted。超时或响应异常为 Unknown，不立即另起新请求重复发件；只有幂等窗口内按相同请求重试，超过窗口需调和或人工核验。可选签名 webhook（原始请求验签、事件 ID 去重）完善 Delivered/Bounced/Complained 等状态，不开放其他 mailbox API。
3. 回复、回复全部与转发由用户确定收件人，尊重原 Reply-To、去重并排除自己，不暴露 Bcc；使用原合法 Message-ID/References，测试 Resend 自定义 header 以及实际收件端是否正确归并线程。首版不提供自动回复。旧 `/api/legacy` 发件维持历史语义，不自动写入人工邮件草稿或公开系统通知内容。

## 5. API（新增均需 Access + mailbox ACL）

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/api/mailboxes` | 可访问邮箱、权限、未读计数 |
| GET | `/api/mailboxes/:id/messages?folder=inbox&cursor=...&q=...` | 列表，稳定时间+ID游标，默认 30 条，最大 100 |
| GET | `/api/mailboxes/:id/threads/:id` | 会话和邮件详情，不自动改变已读 |
| PATCH | `/api/mailboxes/:id/messages/:id` | 已读、星标、归档、移至垃圾或恢复 |
| GET | `/api/mailboxes/:id/messages/:id/raw` | 授权下载原始 EML |
| GET | `/api/mailboxes/:id/attachments/:id` | 授权下载附件，校验归属 |
| POST | `/api/mailboxes/:id/drafts` | 新建草稿 |
| PATCH | `/api/mailboxes/:id/drafts/:id` | 保存草稿，版本号避免覆盖 |
| POST | `/api/mailboxes/:id/drafts/:id/send` | 确认发送，幂等处理 |
| GET | `/api/mailboxes/:id/outbox/:id` | 发送结果/未知状态 |

所有 mailbox/message/attachment ID 使用随机不透明 ID；即使猜到 ID 也无法绕过权限。首版 Trash 是可恢复软删除，永久删除与批量导出、保留期限、空间告警、备份策略通过后再上线。

## 6. 建议代码组织（逐步拆分、避免大重构）

```text
index.js                 # 保留 worker 入口、原旧 API，增加 email/scheduled handler
src/auth/access.js       # 验证 Access、主体标识
src/mailbox/acl.js        # mailbox 权限
src/mailbox/ingress.js    # 收件存储与恢复
src/mailbox/mime.js       # 受限 MIME 解析
src/mailbox/repository.js # D1 参数化查询
src/mailbox/outbox.js     # 发件状态、幂等、Resend 适配
src/mailbox/routes.js     # Webmail API 路由
src/webmail/              # 列表、阅读器、写信、响应式布局
migrations/              # 测试后启用正式 D1 migration
scripts/                 # 配置检查、授权管理员、恢复与测试
```

配置：新增 `WEBMAIL_ENABLED=0` 默认关闭；Worker bindings `MAIL_DB`, `MAIL_OBJECTS`，可选 `MAIL_PARSE_QUEUE`；配置测试/生产独立 D1/R2、独立测试域名/Access 账号。既有 `FROM_EMAIL`, `RESEND_API_KEY`, `CLIENT_TOKEN`, `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD` 保留。真实 ID、密钥、账号不进入 Git，示例仅使用占位值。

## 7. 分期与验收

1. **存储与接收**：本地 D1/R2、邮件接收 handler、原始 EML、恢复状态、样本测试；未变更正式 DNS/MX。
2. **邮箱界面**：收件箱/已发送/草稿/归档/星标/垃圾/已删除、邮件阅读、附件；桌面与手机交互、空白和加载失败状态，Access 与邮箱越权测试。
3. **完整发件闭环**：复用富文本编辑器、回复/全部回复/转发、发件状态、幂等、草稿；旧 API 回归。
4. **独立测试子域联调**：真实外部邮箱发送到测试地址，测试中英文、多种 MIME、最大附件、伪造 From/To、跨域、垃圾、超限、重试、R2/D1 故障、并发、同 Message-ID 不同内容和恢复；校验实际回复线程、投递及费用。压测后判断 Workers Free 是否足够。
5. **正式切换**：先备份现有 MX、SPF、DKIM、DMARC，检查域名是否由 Cloudflare 托管 DNS、是否已有其他收件方。验证独立测试收发、通过用户确认后再修改正式 DNS，保留可回退旧 MX 及路由。监控未解析任务、发送未知、垃圾、用量和存储。密钥与真实 DNS 不在代码设计阶段改动。

最重要的验收标准：任何已被邮件服务器成功接收的邮件应有可找回的原件；任何已发送或状态未知的邮件都不会被静默重复发送；任何用户都无法读到未授权邮箱；既有 OATDB 通知仍可正常发送。

## 8. 官方文档

- Cloudflare Email handler、SMTP 重试及重复处理：https://developers.cloudflare.com/workers/runtime-apis/handlers/email/
- Cloudflare Routing、MX 配置：https://developers.cloudflare.com/email-service/get-started/route-emails/
- Cloudflare Email Service 价格与限制：https://developers.cloudflare.com/email-service/platform/pricing/ ；https://developers.cloudflare.com/email-service/platform/limits/
- D1 批处理与事务：https://developers.cloudflare.com/d1/worker-api/d1-database/
- R2 价格：https://developers.cloudflare.com/r2/pricing/
- Resend 发件 API：https://resend.com/docs/api-reference/emails/send-email ；幂等：https://resend.com/blog/engineering-idempotency-keys

## 9. v2 本地实现进度与上线前差异

已实现：Worker `email` / `scheduled` 入口、原始 EML 先落 R2、D1 收件状态、PostalMime 解析、私有附件及权限下载、三栏响应式 UI、地址切换、邮件索引搜索、星标/已读/归档/垃圾/恢复、草稿版本 CAS、文本回复/回复全部/转发、新发件地址 ACL、Resend 幂等 payload 与接受/未知状态。旧网关默认仍为写信页。独立 Rich-text composer 保留在 `/compose`，Webmail 内置草稿首版为纯文本（外来 HTML 只作存储，不渲染）；正式多媒体 HTML 预览、转发原附件的自动复制、投递事件 webhook、消息级永久删除、全文索引、旧 R2 草稿版本及失败解析孤儿对象清理、发送端实际 RFC Message-ID / 会话归并需要随后完善。线程列表目前只加载元数据，再进入具体消息。拒绝/未配置情况或 Access 签名验证失败不泄露邮件。现有 `/api/legacy` 发件默认不写入人工 Sent，保留旧行为；启用 Webmail 后 `/compose` 与 `/api/send` 需对原固定发件地址有 write/admin 权限，避免只读成员绕过新邮箱 ACL。

在本地用 Miniflare D1/R2、模拟 Resend 和独立无头 Chrome 验证流程，不宣称真实 SMTP、实际域名的 DNS、Cloudflare Free CPU 配额和实际投递已验证；上线前需独立测试域真实联调及存储失败/限额、跨服务恢复演练。

### UI 优化

独立维护 `src/webmail/styles.js`，保持无外部 CSS/JS 资源。采用三栏独立滚动、按日分组、未读圆点和选中态、邮件操作分组、专注阅读宽度、附件行、折叠抄送/密送/Reply-To、保存/未保存草稿提示、可见的发送状态和移动端列表→阅读流。搜索在当前邮箱文件夹中，可清除筛选；错误提示桌面/移动端可见。Chrome 测试覆盖阅读、搜索、回复、可选收件人、草稿保存和模拟发送，截图验证桌面与 375px 手机；不改变邮件接口和发送授权。

### 安全整改补充

2026-12-29 安全审计后，启动 `0002_security.sql` 添加持久配额与操作者记录。旧独立网关仍兼容服务器间 JSON 发信；Webmail 启用时旧接口同样检查共享日配额，D1 故障时失败关闭。旧草稿覆盖后只回收确定无任何 DB 引用的历史临时对象；未明确的对象保留以防误删。入站邮件暂时全部标记未独立认证，不基于未经信任的 Message-ID/References 自动合并到其他会话；手动回复照常关联选中的邮件。
