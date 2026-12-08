# DomainDrop Monitor (Docker All-in-One 全栈版)

将 **Web 可视化工作台 + 后端直连 RDAP/WHOIS 引擎 + 24/7 定时巡检与多渠道推送** 打包进单个轻量 Docker 镜像。

## 核心特性
- **前后端一体单容器**：一个镜像同时提供网页 UI 与后台持久化守护任务，关闭浏览器后依然 24/7 监控。
- **后端直连查询**：由容器后端发起 RDAP（自动兜底 IANA Port 43 WHOIS）查询，彻底解决浏览器跨域限制。
- **自动续费伪延期 (+1年) 引擎**：自动识别 `clientHold` / `autoRenewPeriod` + 明年到期的伪延期场景，支持一键减 1 年推算真实释放窗口与过期拍卖风险提示。
- **多渠道实时推送**：内置邮箱 (SMTP)、企业微信群机器人、Telegram Bot（支持自定义反代地址）、软糖/方糖 (Server酱 Turbo & Server酱³)、自定义 Webhook，网页端可直接配置并一键测试。
- **子路径反代友好**：前端全部采用相对路径 `./api/...`，可直接挂载在 Nginx 子路径下使用。

## 快速构建并推送至 Docker Hub (`zlshi/domain-drop-monitor`)

```bash
chmod +x build_and_push.sh
./build_and_push.sh
```

## 任意服务器一键运行

```bash
docker compose up -d
```

或使用 `docker run`：

```bash
docker run -d \
  --name domain-drop-monitor \
  --restart unless-stopped \
  -p 8080:8080 \
  -e TZ=Asia/Shanghai \
  -e ADMIN_PASSWORD="" \
  -v $(pwd)/data:/app/data \
  zlshi/domain-drop-monitor:latest
```

启动后访问 `http://<服务器IP>:8080` 即可使用。
