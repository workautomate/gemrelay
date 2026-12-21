# gemrelay 项目交接

## 项目定位
- 仓库来源：上游 `https://github.com/DicSeek/gemlatch`（`upstream`，`v0.6.7`，GPL-3.0-only），二次开发主仓库 `https://github.com/workautomate/gemrelay`（`origin`，公开仓库）。
- 当前版本：**`v0.10.2`+**（已更名为 `GemRelay` / `workautomate/gemrelay`，`main` 包含 `v0.10.2` 之后的 PR #59 安全与性能加固及 PR #60 网络/协议增强）。
- 核心架构：**专用 Chrome Broker + Reverse MCP Hub 分布式架构**——将 Chrome CDP（`127.0.0.1:9222`）集中托管在专用 Chrome 宿主机，开发机无需安装 Chrome 也无需各自架设公网隧道，通过 `--connect-broker` 出站 WSS 反向连接 Broker，由唯一公网 `@gemrelay` 入口路由至对应开发机本地沙箱网关。

## 关键目录与核心模块
- `src/broker/{mod,protocol,client,server,tunnel,agent_tunnel,mcp_fallback,lan_discovery}.rs`：
  - `gemrelay broker` 服务端（常量时间 Bearer 鉴权、受信任代理 `--trusted-proxies` IP 边界防头伪造与 `429` 限流、全局 FIFO 槽位互斥与 RAII 排队计数、孤立会话 TTL 自动回收、跨机模型冷却表、临时附件 `0600` 落盘与 Drop 清理、标签页失败自动回收、去重 Webhook 告警、运行时日志级别热切 `POST /broker/v1/log-level`）。
  - `BrokerClient`：原生 `reqwest`（`rustls` + HTTP/2 连接池，零外部 `curl`/OpenSSL 依赖，支持主备 Broker 自动切换、RFC 1918 局域网不可达时自动加密 UDP 发现，以及 Cloudflare Access Service Token）。
  - Reverse MCP Hub（`tunnel.rs` + `agent_tunnel.rs` + `mcp_fallback.rs`）：全双工 WebSocket（`GET /broker/v1/agent-ws`）Text 控制帧 + Binary 零 Base64 数据帧多路复用、独立 `.runtime/hub-mcp.key`（`0600`）双密钥隔离、Mode A（`/mcp/{hub_key}`）与 Mode B（`/mcp/by-client/{client_id}/{hub_key}`）、`Mcp-Session-Id` 30 分钟粘性路由、零开发机离线 MCP 握手兜底、只读 MCP 请求瞬态断线自动重连重试（写/执行严格 fail-fast）、MCP `2026-07-28` 协议兼容（`server/discover`、`ttlMs`/`cacheScope`/`resultType`）与 `connected_agents` 健康上报。
  - `lan_discovery.rs`：零新增依赖 RFC 2104 HMAC-SHA256 加密 UDP 局域网发现（`GRD1`，默认非回环监听 UDP `41828`，`--lan-discovery-port 0` 禁用）。
- `src/compression.rs` & `src/runtime_state.rs` & `src/sandbox.rs`：
  - `>= 4 KiB` 非 SSE MCP JSON 响应按 `Accept-Encoding: gzip` 自动 Level-4 Gzip 压缩（纯 Rust `flate2`）。
  - `ClientIdLock` 内核排他文件锁（防止本机重复拉起同 `client_id` 的 `--connect-broker` 互相踢线）；`SandboxPath` 与 `is_sensitive_filename` 拦截 `.ssh`/`.aws`/`.kube`/`.gnupg`/`.azure`/`.gcloud` 等凭据目录及敏感文件名。
- `src/chrome_profile.rs`：独立 `--user-data-dir` 多 Profile 发现与交互式选择（解析 `Local State` `profile.info_cache`/`last_used` + 目录回退），驱动 `gemrelay chrome profiles`、`gemrelay chrome start` 与 Setup Studio `POST /api/chrome-profiles`。
- `src/main/setup_ui.{rs,html}`：`gemrelay setup` 本地 Web 配置中心（回环监听、CSRF/Origin 防护、Chrome Profile 扫描与一键启动、Cloudflare Tunnel/Access 配置、`broker.toml` 生成、单行 `gemrelay config import <gemrelay1:...>` 配对载荷导出）。
- `src/snapshot.rs` & `src/main/server.rs`：`--snapshot-retention-hours`（默认 `72`，受 pending `restore.json` 保护）与回环控制面 `GET/POST/DELETE /local/read-roots` 动态只读挂载。
- `src/delegate/{browser_backend,watchdog,batch}.rs` & `src/delegate/doctor/{mod,checks}.rs`：本地 CDP / 远端 Broker 统一抽象、`delegate` / `delegate-batch` / `research` / `imagine` / `doctor` 全链路支持。
- `.github/workflows/{ci,release,sync-lockfile}.yml`：
  - `ci.yml`：三平台 `cargo test --locked`、`fmt`、`clippy -D warnings`、MSRV 1.96、依赖策略门禁与三平台构建。
  - `release.yml`：打 `vX.Y.Z` tag 自动执行完整质量门禁并产出 **4 平台**已验证归档（`windows-x86_64`、`linux-x86_64` 静态 musl、`linux-aarch64` 静态 musl、`macos-aarch64`）+ `SHA256SUMS.txt`。
  - `sync-lockfile.yml`：`workflow_dispatch` 自动更新 `Cargo.lock`（及可选 `cargo fmt --all`）并回写分支，解除无本地 `cargo` 环境限制。

## 仓库分工与运维约束
- `upstream`（`https://github.com/DicSeek/gemlatch`）：上游参考仓库，择优同步。
- `origin`（`https://github.com/workautomate/gemrelay`）：二次开发主仓库。
- 服务端反代聚焦 **`cloudflared`（Cloudflare Tunnel）** 与 **`Caddy`**，Broker 默认绑定 `127.0.0.1:3007`（局域网双活时配合 `--allow-cidrs`）。
- 当前 VPS（1GB 内存）未安装本地 `cargo`，依赖更新与全量编译/测试统一交由 GitHub Actions（`sync-lockfile.yml` / `ci.yml` / `release.yml`）执行。

## 版本里程碑（已全部合入 `main` 并发布）
- **`v0.7.0`（PR #38 等）**：`BrokerClient` 迁移至原生 `reqwest` rustls HTTP/2；新增 `gemrelay setup` 可视化配置中心、`gemrelay config import` 单行配对、宣言式 `broker.toml`、Cloudflare Access Service Token、运行时日志级别热切换（`/local/log-level` & `/broker/v1/log-level`）与 `linux-aarch64` 四平台 Release 构建。
- **`v0.8.0`（PR #40, #42, #43）**：落地 Reverse MCP Hub（全双工 WS + Binary 帧 + `hub-mcp.key` 双密钥隔离 + `--connect-broker` + `connected_agents`）、Setup Studio/`config import` 接入、快照 TTL 自动清理（`--snapshot-retention-hours`）与回环 `/local/read-roots` 动态只读挂载。
- **`v0.8.1`（PR #45, #46）**：新增专用 `--user-data-dir` 多 Chrome Profile 发现与交互式选择（`src/chrome_profile.rs`、`gemrelay chrome profiles|start`、Setup Studio `POST /api/chrome-profiles` 与下拉选择、`start-chrome.{sh,ps1}` / `start-broker.ps1` / `watch-gemrelay.ps1` / `install-windows-task.ps1` 全链路透传）。
- **`v0.9.0`（PR #49）**：项目正式从 `GemLatch` / `gemlatchremote` 更名为 **`GemRelay`（`gemrelay`）**，全量同步 crate、二进制名、`GEMRELAY_*` 环境变量、`gemrelay1:` 配对码、配置与规则路径、四平台 Release 归档命名及仓库地址（`workautomate/gemrelay`）。

- **`v0.10.0` ~ `v0.10.2`（PR #51-#58）**：三阶段性能优化套件（预热标签页池、事件驱动探针、多 CDP 池、CoW、分片锁）、Windows Profile 展开与 Cloudflared 服务检测、Doctor 识别 Reverse MCP Hub、Broker 零开发机离线 MCP 握手兜底、Deep Research 抽屉激活与报告提取修复。
- **Post-`v0.10.2` 加固与协议升级（PR #59, #60）**：
  - **PR #59**：Broker `--trusted-proxies` 严格反代 IP 边界、回环控制面 `X-Forwarded-Proto`/`Sec-Fetch-Site: cross-site` 拦截、敏感凭据目录黑名单、`ClientIdLock` 防双开、`gemrelay doctor` 代理/TUN 冲突体检、`>= 4 KiB` MCP JSON Gzip 压缩与 `tools/list` 顺序预算回归测试。
  - **PR #60**：零新依赖 HMAC-SHA256 加密 UDP 局域网 Broker 发现（`GRD1`）、Reverse MCP Hub 只读请求瞬态断线透明重试、MCP `2026-07-28` 协议兼容（`server/discover`、`ttlMs`/`cacheScope`/`resultType`）。

## 当前状态与待规划事项
- 已完成：`local-mcp` 对比提炼的 P0/P1（PR #59）与 P2（PR #60）改造全部落地并通过 CI 门禁合入 `main`。
- 待规划：`docs/reverse-mcp-hub-design.md` 中的 M3（Windows 原生 `AppContainer` 强沙盒 `--windows-appcontainer`）以及下一版 `v0.11.0` 正式 Release 打包按需排期。
