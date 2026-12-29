# Webmail 安全审计与整改（2026-12-29）

范围：本地 `cloudflare-resend-email-gateway` 源码、数据库 migration、前端交互和 npm 锁文件。全部安全验证使用一次性 Miniflare D1/R2、模拟 Resend、合成 Access JWT；未扫描正式站点、未使用真实邮件或密钥。风险分级为本项目风险优先级，不代表正式 CVSS。

| 优先级 | 问题 | 整改与验证 |
|---|---|---|
| 高 | Webmail 新发件接口没有跨请求限流；旧接口仅对单实例限流。 | D1 原子窗口计数，操作者/邮箱/账户收件人数额度；11 次模拟发送中第 11 次被拦，5 个并发配额请求仅通过 2 个。旧独立模式仍须 WAF 或平台集中式限流。 |
| 高 | 旧发件 HTTP 输入无完整请求体边界，HTML 正则清理无法证明安全，附件未严格验证。 | 请求 15 MiB、正文 2 MiB、30 附件/总计 10 MiB、合法 Base64；解析器标签/属性/协议/样式白名单，异常输入与编码 URL 回归。 |
| 中 | 公开深度健康检查可使用服务端凭据调用上游并暴露诊断。 | 公共探针仅存活；深度检查认证与发送权限，错误脱敏；未登录不发起 Provider 请求。 |
| 高（条件性） | 旧模式缺少 JWT 必要 exp/sub 检查，跨站请求边界依赖 Access Cookie 设置。 | RS256、issuer/audience/exp/sub/iat/email 必要字段、同源 JSON，移除 wildcard CORS；签名夹具的旧/新模式均拒绝不完整身份与不可信 Origin。真实 Access 配置须独立核查。 |
| 中 | 旧 API 无明确幂等，可能在不确定响应后重复发送并回传上游原始错误。 | 支持调用方稳定 Idempotency-Key，原浏览器编辑器复用未变化 payload 的 key；不提示盲目重发。服务端调用方需稳定提供 key，未提供 key 时不能保证去重。 |
| 高 | 入站和草稿未限制每日费用，草稿重复保存造成 R2 历史临时对象增长。 | 入站数量/字节、草稿写入字节、搜索/写操作额度；草稿 CAS 后确认无 DB 引用再回收旧临时对象，三次保存仅两份当前对象。入站超过额度暂时失败让 SMTP 重试。 |
| 中 | MIME 声称的发件人与 Reply-To 可能不一致，伪造 References 可将不可信邮件合并到其他线程。 | 明确展示未验证状态及有差异的 envelope sender/Reply-To，入站暂不自动合并；手动回复保留线程。真实 Cloudflare MX 与 RFC 8601 解析未验证，绝不宣称认证通过。 |
| 中 | 邮箱成员撤销与在途发件/草稿状态并发存在竞态，缺少操作者记录。 | 发送意图/claim 复查 D1 ACL、发送前再次校验权限、记录 actor/dispatcher；模拟撤销后未调用 Provider。已进入供应商处理的请求不能撤回；草稿移动使用条件更新。 |

## 依赖

初始 `npm audit --omit=dev` 已知生产依赖漏洞为 0；完整审计发现 6 个受影响开发依赖包（5 high、1 moderate，Wrangler/Miniflare/undici/sharp/ws/semver）。更新 Wrangler 至 4.177.0、适配 Miniflare 5 并引入 parser-based HTML sanitizer 后重新执行 npm 官方完整审计：**0 已报告漏洞**。这不是绝对安全证明。测试用服务器不会连接真实服务。

## 已验证有效的边界

- 每个查询附带邮箱及身份 ACL，跨邮箱 list/detail/attachment 读取被拒绝；Client Token 不能读取邮箱。
- D1 参数化 SQL，私有 R2 下载 `application/octet-stream`、attachment + nosniff，邮件前端纯文本渲染，CSP nonce，无远程追踪图片自动加载。
- 收件成功前先持久化原件，模拟 D1/R2 失败有守护恢复；新发件先持久化 payload 和幂等状态，未知结果不自动重复发送。`npm test`、`npm run test:security`、Chrome 本地测试、Wrangler dry-run 和本地 workerd 构建产物存活检查均通过。

## 上线前仍必须处理

真实 DNS/MX、Access 精确应用 AUD 与 Cookie/Service Token 配置、私有 R2 bucket、正式 D1 migrations、密钥最小权限、用量/账单告警与存储上限/保留策略、SMTP 真实发件域认证、真实大邮件和低 CPU 的压测、备份恢复、投递事件签名 webhook（当前仅证明 provider accepted，不能等同 delivered）。未启用 D1 的 standalone legacy 路由需边缘限流与来源限制；日配额只限制增长速度不等于总存储上限。未知发件状态须手工核验，不自动重发。未清理长期历史入站原件或旧异常孤立对象，防止误删用户邮件。上述部署条件不由源码审计保证。
