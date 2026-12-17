# Duoduo Terminal

轻量级单二进制堡垒机与远程访问网关（灵感源自 Next Terminal），相比 JumpServer 零外部数据库与消息队列依赖，开箱即用。

## 核心特性

- **多协议 Web 远程访问**：
  - **SSH 终端**：内置 VT100/ANSI Web 终端（16/256/TrueColor、缩放、多标签并发、粘贴、快捷键）+ **SFTP 文件管理抽屉**（浏览、上传、下载、新建目录、删除）。
  - **VNC 远程桌面**：内置纯前端 HTML5 Canvas **RFB 3.8** 客户端，支持无密码与 VNC Auth（DES），无需 `guacd` 即可直连或经由网关访问。
  - **RDP 远程桌面**：内置 **Guacamole (`guacd`)** WebSocket 协议桥接，并自动为多跳 SSH 网关与反向安全网关建立临时本地转发隧道；同时支持一键下载 `.rdp` 文件。
- **多层 SSH 网关（正向跳转 / Forward Jump）**：
  - 支持可视化编排任意 N 层跳板链路：`跳板 1 → 跳板 2 → ... → 目标资产`。
  - 每层独立配置密码或私钥（支持加密私钥 passphrase），支持逐跳链路连通性与延迟测试。
  - 支持**混合链路**：`安全网关（反向连接） → 多层 SSH 跳板 → 内网深层目标`。
- **安全网关（反向连接 / Reverse Tunnel Agent）**：
  - 独立轻量二进制 `duoduo-agent` 部署于 NAT / 防火墙后的私网环境，主动向 `duoduo-server` 发起出向 WebSocket 多路复用加密隧道，无需公网入站端口。
  - 实时在线状态、RTT 延迟、活跃隧道数监控与断线自动指数退避重连。
- **全链路安全审计**：
  - **会话录像与回放**：SSH 自动录制 Asciinema v2 (`.cast`)、RDP 自动录制 `.guac`，支持 Web 内置播放器倍速与进度条回放。
  - **实时会话管控**：查看在线会话并支持管理员一键**强制断开（Kick）**。
  - **命令审计与登录日志**：自动提取 SSH 会话执行命令并入库检索；记录所有登录成功/失败日志。
  - **凭据加密与 RBAC**：所有密码与 SSH 私钥均采用 AES-256-GCM 加密存储，支持 `admin` / `operator` / `auditor` 角色权限。
- **极致轻量 & 离线友好**：
  - 单二进制内嵌 Web UI（`go:embed`）+ 纯 Go SQLite（`glebarez/sqlite`，无需 CGO）。

## 快速开始

### 1. 本地编译运行

```bash
make build
./bin/duoduo-server
```

浏览器打开 `http://127.0.0.1:8088`，默认管理员账号：`admin` / `admin123`。

### 2. 部署安全网关（反向连接）

1. 在 Web UI 进入 **安全网关（反向连接）** → 点击 **新建安全网关** → 点击 **部署命令**。
2. 在内网机器直接执行**一键安装命令**（自动识别 Linux/macOS 与 amd64/arm64，优先从本服务端内网直下，其次回退 GitHub Releases，并自动注册 `systemd` 开机自启）：

```bash
curl -fsSL "http://<server-ip>:8088/api/v1/agent/install.sh?token=<gateway-token>" | sudo sh
```

也支持 Docker 一键启动（Host 网络）：

```bash
docker run -d --name duoduo-agent --restart unless-stopped --network host \
  --entrypoint /usr/local/bin/duoduo-agent \
  ghcr.io/li7hai26/duoduo-terminal:latest \
  --server http://<server-ip>:8088 --token <gateway-token>
```

> 离线/纯内网部署可先运行 `make build-agents`（Docker 镜像已内置 `linux/amd64` 与 `linux/arm64`），服务端会自动通过 `/api/v1/agent/download/{os}/{arch}` 提供内网直下。

3. 网关状态变为 **在线** 后，在资产管理中即可将内网 SSH / VNC / RDP 资产绑定到该安全网关，或将其作为多层 SSH 网关的前置入口。

### 3. Docker Compose（含 `guacd` 完整 RDP 支持）

```bash
docker compose up -d --build
```

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `DUODUO_LISTEN` | `:8088` | HTTP/WS 监听地址 |
| `DUODUO_DATA_DIR` | `./data` | SQLite 数据库与录屏存储目录 |
| `DUODUO_GUACD_ADDR` | `127.0.0.1:4822` | Guacamole `guacd` 地址（RDP 使用） |
| `DUODUO_ADMIN_USER` | `admin` | 初始管理员用户名 |
| `DUODUO_ADMIN_PASS` | `admin123` | 初始管理员密码 |
| `DUODUO_JWT_SECRET` | 自动生成持久化 | JWT 签名密钥 |
| `DUODUO_ENCRYPT_KEY` | 自动生成持久化 | AES-256-GCM 凭据加密密钥 |

## 架构文档

详细架构与协议设计请参阅 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。
