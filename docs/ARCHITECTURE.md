# Duoduo Terminal — Architecture & Design Document

> A lightweight, single-binary bastion host & remote access gateway inspired by Next Terminal.
> Supports **SSH (Terminal + SFTP)**, **VNC**, **RDP**, **Multi-layer SSH Gateways (Forward Jump)**, **Security Gateways (Reverse Connection Agent)**, and **Full Session & Command Auditing**.

---

## 1. Design Philosophy

JumpServer is powerful but heavy (requires MySQL, Redis, Celery, KoKo, Lion, Core, Nginx).
**Duoduo Terminal** follows Next Terminal's lightweight philosophy:
- **Single binary** (`duoduo-server`) with embedded Web UI (`go:embed`) and pure-Go SQLite (`glebarez/sqlite`, zero CGO).
- **Standalone Reverse Gateway Agent** (`duoduo-agent`) — single static Go binary deployed inside private/NAT networks, dialing outbound over WebSocket to `duoduo-server`.
- **Optional `guacd`** sidecar (via `docker-compose.yml`) for full native-grade RDP rendering in the browser; VNC works natively out-of-the-box via RFB 3.8 over WebSocket without any external daemon!
- **Composable Transport Layer**: Any protocol (SSH, SFTP, VNC, RDP) can traverse:
  1. **Direct** TCP connection
  2. **SSH Gateway (正向跳转 / Forward Jump)** — configurable multi-layer hop chain (`Hop 1 -> Hop 2 -> ... -> Hop N -> Target`)
  3. **Security Gateway (安全网关 / Reverse Connection)** — outbound multiplexed WebSocket tunnel initiated by `duoduo-agent`
  4. **Hybrid Chain** — `Security Gateway (Reverse) -> Multi-layer SSH Gateway -> Target`

---

## 2. System Architecture

```
                         ┌─────────────────────────────────────────┐
                         │         Browser (Embedded SPA)          │
                         │  SSH Term | SFTP | VNC | RDP | Replay   │
                         └───────────────────┬─────────────────────┘
                                             │ HTTP/REST + WebSocket
                                             ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                           duoduo-server (Go)                               │
│  ┌──────────────┐  ┌────────────────┐  ┌───────────────┐  ┌─────────────┐ │
│  │ Auth & RBAC  │  │ REST API (Gin) │  │ Audit Engine  │  │ SQLite+GORM │ │
│  │ JWT + AES256 │  │ Assets/GW/Logs │  │ .cast / .guac │  │ (Pure Go)   │ │
│  └──────────────┘  └───────┬────────┘  └───────▲───────┘  └─────────────┘ │
│                            │                   │                          │
│  ┌─────────────────────────▼───────────────────┴────────────────────────┐ │
│  │                       Protocol Proxy Layer                           │ │
│  │   SSH/PTY + SFTP   │   VNC (RFB Proxy)   │   RDP (Guacamole Bridge)  │ │
│  └─────────────────────────────────┬────────────────────────────────────┘ │
│                                    │ DialContext(ctx, route, targetAddr)  │
│  ┌─────────────────────────────────▼────────────────────────────────────┐ │
│  │                      Unified Gateway Router                          │ │
│  │  [Direct]   [Multi-hop SSH Jump Chain]   [Reverse Gateway Hub (WS)]  │ │
│  └──────┬───────────────────┬───────────────────────────────▲───────────┘ │
└─────────┼───────────────────┼───────────────────────────────┼─────────────┘
          │                   │                               │ Outbound WS
          ▼                   ▼                               │ (Multiplexed)
     Direct Target     Hop1 ─► Hop2 ─► ... ─► Target    ┌─────┴───────────┐
                                                        │  duoduo-agent   │
                                                        │ (NAT / Private) │
                                                        └────────┬────────┘
                                                                 ▼
                                                        Internal SSH/VNC/RDP
```

---

## 3. Core Packages & Interfaces (Shared Contracts)

### 3.1 `internal/model`
All persistent entities stored in SQLite via GORM:
- `User`: ID, Username, PasswordHash (bcrypt), Role (`admin` / `operator` / `auditor`), Enabled, LastLoginAt
- `Credential`: ID, Name, AuthType (`password` / `private_key`), Username, SecretEnc (AES-256-GCM encrypted password or private key), PassphraseEnc
- `SSHGateway`: ID, Name, Description, SecurityGatewayID (optional hybrid parent), HopsJSON (ordered `[]SSHHop` — each hop has Name, Host, Port, AuthType, Username, SecretEnc, PassphraseEnc)
- `SecurityGateway`: ID, Name, Description, Token (unique auth secret), Status (`online` / `offline`), AgentVersion, RemoteIP, OS, Arch, LastHeartbeatAt, ActiveTunnels
- `Asset`: ID, Name, Protocol (`ssh` | `vnc` | `rdp`), Host, Port, Username, AuthType, SecretEnc, PassphraseEnc, CredentialID (optional), GatewayType (`direct` | `ssh_gateway` | `security_gateway`), SSHGatewayID, SecurityGatewayID, Tags, Description, ExtraConfigJSON (e.g. RDP domain/resolution, VNC color depth)
- `Session`: ID, AssetID, AssetName, Protocol, UserID, Username, ClientIP, GatewayType, GatewayName, Status (`active` | `closed` | `kicked` | `failed`), StartedAt, EndedAt, DurationSec, RecordingPath, RecordingFormat (`cast` | `guac` | `rfb`), BytesIn, BytesOut, ErrorMessage
- `AuditCommand`: ID, SessionID, AssetID, AssetName, UserID, Username, Command, ExecutedAt
- `LoginLog`: ID, Username, ClientIP, UserAgent, Success, Reason, CreatedAt

### 3.2 `internal/tunnel` (Multiplexed Reverse Tunnel)
Custom zero-dependency binary framing protocol over WebSocket (`github.com/coder/websocket`):
- Frame header: `[Type:1B][StreamID:4B BE][Length:4B BE][Payload:N B]`
- Frame types:
  - `FrameOpen (0x01)`: Server -> Agent `{network, address}` to open a TCP connection to an internal target
  - `FrameOpenOK (0x02)`: Agent -> Server target connected
  - `FrameOpenErr (0x03)`: Agent -> Server dial error message
  - `FrameData (0x04)`: Bidirectional stream data
  - `FrameClose (0x05)`: Bidirectional stream close
  - `FramePing (0x06)` / `FramePong (0x07)`: Keepalive & RTT measurement
  - `FrameMeta (0x08)`: Agent metadata (version, OS, arch, hostname)
- Exposes standard `net.Conn` for each multiplexed stream (`StreamConn`), so SSH, VNC, and RDP proxies work transparently over it!

### 3.3 `internal/gateway` (Unified Dialer & Multi-hop SSH)
- `Router` implements:
  ```go
  Dial(ctx context.Context, asset *model.Asset, store StoreReader) (net.Conn, func(), error)
  DialSSHChain(ctx context.Context, hops []ResolvedHop, baseDial DialFunc, targetAddr string) (net.Conn, func(), error)
  ```
- Multi-hop SSH Gateway:
  - Hop 1 dials using `baseDial` (either `net.Dialer` for direct, or `GatewayHub.DialViaAgent` if attached to a Security Gateway!).
  - Hop `i` dials Hop `i+1` via `prevSSHClient.Dial("tcp", hopAddr)`.
  - Final hop dials `targetAddr` via `lastSSHClient.Dial("tcp", targetAddr)`.
  - Returns the final `net.Conn` plus a `cleanup()` closure that tears down all intermediate SSH clients in reverse order.

### 3.4 `internal/audit`
- `CastRecorder`: Writes Asciinema v2 `.cast` files (`{"version":2,"width":...,"height":...}` header + `[elapsed, "o", data]` events).
- `CommandExtractor`: Parses terminal stdin/PTY stream (handling Enter, Backspace, Ctrl+C, Ctrl+U, escape sequences) to record executed commands into `audit_commands`.
- `GuacRecorder`: Records Guacamole protocol instructions with timestamps for RDP/VNC playback.
- `SessionManager`: Tracks live active sessions in memory (`map[string]context.CancelFunc`) so admins can view and **Kick/Terminate** active sessions in real time.

### 3.5 `internal/protocol`
- **SSH + SFTP**: WebSocket JSON/binary protocol (`input`, `resize`, `ping` -> `output`, `status`, `error`), plus REST SFTP endpoints using `ssh` SFTP subsystem (clean lightweight SFTP v3 client or `exec`-fallback).
- **VNC**: Binary WebSocket <-> TCP proxy via `gateway.Router`, with byte counting, session lifecycle, and audit logging.
- **RDP (Guacamole)**: WebSocket <-> `guacd` TCP bridge. If the RDP asset uses an SSH Gateway or Security Gateway, opens a temporary `127.0.0.1:0` local TCP forwarder routed through `gateway.Router` and instructs `guacd` to connect to that local port! Also provides `.rdp` file generation endpoint.

### 3.6 `web/` (Embedded Modern SPA)
- Embedded via `web/embed.go` (`//go:embed static/*`).
- Zero build-time network dependency; clean modular ES6 + dark-theme CSS.
- Views: Login, Dashboard, Assets, SSH Gateways (multi-hop builder), Security Gateways (agent setup + live status), Active Sessions, Audit Logs & Interactive Replay Player, Web SSH Terminal (with ANSI/VT100 + SFTP), Web VNC Canvas Client (RFB 3.8), Web RDP Canvas Client (Guacamole).

---

## 4. API Overview

- `POST /api/v1/auth/login`, `GET /api/v1/auth/me`, `POST /api/v1/auth/change-password`
- `GET /api/v1/dashboard/stats`
- `CRUD /api/v1/assets`, `POST /api/v1/assets/:id/test`, `GET /api/v1/assets/:id/rdp-file`
- `CRUD /api/v1/credentials`
- `CRUD /api/v1/ssh-gateways`, `POST /api/v1/ssh-gateways/:id/test`
- `CRUD /api/v1/security-gateways`, `POST /api/v1/security-gateways/:id/regenerate-token`
- `GET /api/v1/agent/connect` (WebSocket endpoint for `duoduo-agent`)
- `GET /api/v1/ws/ssh/:assetId` (WebSocket SSH terminal)
- `GET /api/v1/ws/vnc/:assetId` (WebSocket VNC RFB proxy)
- `GET /api/v1/ws/rdp/:assetId` (WebSocket RDP Guacamole proxy)
- `GET /api/v1/sftp/:assetId/list`, `POST .../upload`, `GET .../download`, `DELETE .../remove`, `POST .../mkdir`
- `GET /api/v1/sessions`, `POST /api/v1/sessions/:id/kick`, `GET /api/v1/sessions/:id/recording`
- `GET /api/v1/audit/commands`, `GET /api/v1/audit/login-logs`
- `CRUD /api/v1/users` (admin only)
