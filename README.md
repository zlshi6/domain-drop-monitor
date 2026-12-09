# DomainDrop Monitor (v2.2 站点图标 & Nginx 443 反代优化版)
# Author Gemini,LionDragon

## v2.2 更新内容
1. **新增站点 Favicon 图标**：添加 `static/favicon.ico` 并在前端 `<head>` 声明及后端 `/favicon.ico` 路由直出，消除浏览器标签页无图标与 `/favicon.ico` 404 问题。
2. **宿主机默认端口调整为 `8089`**：`docker-compose.yml` 宿主机映射改为 `127.0.0.1:8089:8080`，避开常见 `8080` 端口冲突，并新增 `nginx.conf.example` 支持多域名共用 `443` 端口反代。

## v2.1 核心升级
1. **GitHub Actions 自动按北京时间日期打标**：每次推送到 `main` 分支自动产出 `YYYYMMDD` 与 `YYYYMMDD-<run_number>` 双日期标签（默认不覆盖 `latest`）。
2. **后台彻底隐私隔离（默认防裸奔）**：
   - 未登录访问网页仅能使用公开的「域名查询推演」与「注册商比价」，后台监控队列、推送通道密钥、运行日志完全隐藏且后端 API 全部拦截 (`401`)。
   - 若部署时未设置环境变量 `ADMIN_PASSWORD`，首次点击「管理员登录」会强制引导初始化高强度加盐哈希密码（PBKDF2-SHA256），绝不放行未授权访问。
   - 支持 `REQUIRE_LOGIN_FOR_ALL=true` 开启全站门禁（连首页查询页也需登录后可见）。
   - 采用 `HttpOnly` 签名 Session Cookie + 5 次输错锁定 5 分钟防爆破。
   - 推送配置中的 SMTP 密码、Bot Token、Webhook URL、Server酱 SendKey 均脱敏返回为 `********`，保存时保持掩码不覆盖原值。

## Docker Compose 部署与 Nginx 443 反向代理

1. **启动容器（宿主机默认监听 `127.0.0.1:8089`）**：
   `docker-compose.yml` 已避开常见的 `8080` 端口，将宿主机 `127.0.0.1:8089` 映射到容器内部的 `8080` 端口：
   ```bash
   docker compose up -d
   ```

2. **配置宿主机 Nginx 多域名共用 443 端口**：
   若宿主机 `80`/`443` 端口已被其他站点占用，可直接参考项目根目录下的 `nginx.conf.example` 新增独立虚拟主机配置（通过 `server_name` 与 SNI 区分不同域名，不包含 `default_server`）：
   ```bash
   # CentOS / RHEL / 官方 Nginx 示例
   sudo cp nginx.conf.example /etc/nginx/conf.d/domain-drop-monitor.conf
   # 编辑其中的 drop.example.com 与 SSL 证书路径后校验并重载
   sudo nginx -t && sudo systemctl reload nginx
   ```
   > 配置中已透传 `X-Forwarded-For`（用于登录限流）与 `X-Forwarded-Proto`（用于 HTTPS 下自动启用 `Secure` Cookie），并将 `proxy_read_timeout` 调整为 `180s` 以适配批量巡检请求。
