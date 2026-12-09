# DomainDrop Monitor (v2.1 安全加固 & 日期自动打标版)
# Author Gemini,LionDragon2
## v2.1 核心升级
1. **GitHub Actions 自动按北京时间日期打标**：每次推送到 `main` 分支自动产出 `YYYYMMDD` 与 `YYYYMMDD-<run_number>` 双日期标签（默认不覆盖 `latest`）。
2. **后台彻底隐私隔离（默认防裸奔）**：
   - 未登录访问网页仅能使用公开的「域名查询推演」与「注册商比价」，后台监控队列、推送通道密钥、运行日志完全隐藏且后端 API 全部拦截 (`401`)。
   - 若部署时未设置环境变量 `ADMIN_PASSWORD`，首次点击「管理员登录」会强制引导初始化高强度加盐哈希密码（PBKDF2-SHA256），绝不放行未授权访问。
   - 支持 `REQUIRE_LOGIN_FOR_ALL=true` 开启全站门禁（连首页查询页也需登录后可见）。
   - 采用 `HttpOnly` 签名 Session Cookie + 5 次输错锁定 5 分钟防爆破。
   - 推送配置中的 SMTP 密码、Bot Token、Webhook URL、Server酱 SendKey 均脱敏返回为 `********`，保存时保持掩码不覆盖原值。
