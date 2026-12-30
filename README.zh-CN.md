<p align="center">
  <img src="resources/icon.png" alt="Kite" width="96" height="96" />
</p>

<h1 align="center">Kite</h1>

<p align="center">
  基于 <code>sing-box</code> 的跨平台桌面代理客户端，支持 <strong>macOS</strong>、<strong>Windows</strong> 与 <strong>Linux</strong>。<br />
  使用 Go（<a href="https://github.com/egoist/mygo">mygo</a>）、React、TypeScript、Tailwind CSS 以及内嵌 <code>sing-box</code> 内核构建。
</p>

<p align="center">

[English](./README.md) | 简体中文

</p>

![Kite 活动页](./docs/screenshots/activity-zh.jpg)

---

## 核心特性

- **本地优先的 TUN、系统代理与局域网共享接管**
  提供独立的 `TUN`、`System Proxy` 与 `Allow LAN`（`0.0.0.0`）开关及可配置的 `Mixed Port`（默认 `1088`）。本地代理参数始终覆盖订阅默认配置，切换 `TUN` 无损生效，不会丢弃当前已应用的配置状态。

- **macOS / Windows / Linux 全平台特权 Helper 进程隔离**
  将内嵌 `sing-box` 内核托管于独立特权守护进程——macOS `launchd` LaunchDaemon、Windows SCM 服务（Named Pipe IPC）以及通过 `pkexec` 安装的 Linux `systemd` 服务（支持 KDE/GNOME 用户会话级系统代理）。首次安装授权一次，日常开关 TUN 零弹窗，关闭界面窗口后代理连接持续运行不断网。

- **内置零配置规则 / RuleSet / 分流 DNS 引擎**
  内置常用路由预设（国内直连、局域网直连、阻断 QUIC、AI 代理、广告拦截）、最高优先级自定义规则与自定义 RuleSet；支持本地 `.srs` 规则集缓存、GitHub Actions 每日同步 `rulesets-latest` 以及直连/代理下载分流切换，同时提供分流 DoH DNS、自定义 Hosts 覆盖与原生 `sing-box` JSON 一键开关 Kite 规则。

- **纯 Go 订阅引擎**
  支持通过 HTTP/HTTPS（直连或经由代理）及本地文件拉取订阅，原生解析 Clash YAML、SIP008、各类节点 URI（`ss://`、`vmess://`、`vless://`、`trojan://`、`hysteria2://`、`anytls://`）以及原生 `sing-box` JSON，内置信息节点过滤与 **草稿（Draft）-> 校验（Validate）-> 原子应用（Atomic Apply）** 流程，非法配置绝不中断运行中的内核。

- **智能动态网卡路由**
  在出站 `bind_interface` 中支持 `auto:wireguard`、`auto:tailscale` 与 `auto:cidr:<CIDR>`，后台自动探测活动网卡并在 VPN `utun` 网卡编号变化时热重载内核。

- **实时遥测、连接检查器与路由诊断**
  基于 `sing-box` `TrafficManager` 实时采集上下行速率、直连/代理分布及 `Client / Domain / Policy` 流量统计；内置可检索的实时连接检查器（活跃连接 + 近 5 分钟历史连接），支持一键创建直连/代理/拒绝规则，并提供实时域名/IP 路由与 DNS 命中测试。

- **跨平台原生安装包、SHA-256 自动更新与诊断**
  提供 macOS（`.dmg`）、Windows（NSIS `-setup.exe`）与 Linux（`.deb` / `.rpm`）原生安装包，内置基于 GitHub Releases Atom Feed 的定时/手动应用内自动更新（SHA-256 校验）与结构化文件日志诊断。

- **HTTPS/HTTP MITM 抓包、HTTP Rewrite 与 AI Agent 接入（MCP + Skill）**
  内置 Root CA 一键信任与局域网扫码引导，实时捕获并自动解压、Wire 级解码 gRPC/Protobuf 报文，支持多选 HAR/cURL 导出与 Surge 风格 HTTP 重写（`redirect` / `reject` / `header` / `mock` / `body`）。对外提供双模 MCP（`stdio` + 本地 `127.0.0.1` HTTP）与 Agent Skill，支持联动 **[Pinky](https://github.com/DIYgod/pinky)** 自动操纵真机 App 并抓包分析。

---

## 命令行控制（CLI）

Kite 支持通过无头 CLI 控制全部 GUI 功能，无需桌面窗口在线；当桌面端在运行时，CLI 变更会自动通知托盘与前端即时刷新：

- **Linux**：直接使用 `/usr/bin/kite`（在 SSH 下支持 `sudo kite helper install` 无头提权）。
- **macOS**：执行一次 `/Applications/Kite.app/Contents/MacOS/Kite cli-install` 即可软链到 `/usr/local/bin/kite`。
- **Windows**：安装包内附带控制台入口 `kite-cli.exe`（位于安装目录并可加入 `PATH`）。

```bash
# 运行状态、核心启停与分流模式
kite status
kite start | stop | restart
kite mode [rule|global|direct]
kite tun [on|off]
kite sysproxy [on|off]

# 订阅、策略组、规则、DNS 与规则集管理
kite sub list
kite sub add --name my-sub --url https://example.com/sub.json
kite sub refresh <id> && kite sub apply <id>
kite policy list | select <group> <outbound> | test <group>
kite rule list | test example.com --port 443
kite dns get | set --strategy prefer_ipv4
kite ruleset list | sync

# 结构化 JSON 输出、日志查看、应用更新与 Shell 自动补全
kite mitm status | on | off | captures | clear
kite mcp                        # stdio MCP 服务端
kite skill status | install all
kite status -o json
kite logs --source helper --limit 100
kite update check | install
kite completion fish | source   # 同样支持 zsh 与 bash
```

---

## AI Agent 接入（MCP & Skill）

Kite 支持 **Claude Code**、**Codex CLI**、**Antigravity** 与 **Cursor** 通过 MCP 协议和 Agent Skill 直接接管代理、开启/暂停抓包、注入临时 Rewrite/Mock 规则与诊断路由；结合 **[Pinky](https://github.com/DIYgod/pinky)**（`phone_*`）还可实现全自动真机 App 抓包与协议分析。

### 方式一：`bunx` / `npx` 安装 Skill

```bash
bunx skills add rayz2099/kite
# 或
npx skills add rayz2099/kite
```

### 方式二：直接对 Agent 说一句话

把下面这句话发给你的 Agent 即可自动接入：

> 帮我安装 https://github.com/rayz2099/kite 的 Kite Skill 并配置 Kite MCP（`kite-cli mcp`），完成后调用 `kite_status` 验证连通性。

### 方式三：在 Kite 设置页或 CLI 一键安装

打开 **设置 -> Agent 接入（MCP & Skill）** 可以：

- 开关 **本地 HTTP MCP 服务**（`127.0.0.1:18923/mcp` + Bearer Token），配置 **只读安全模式**、**敏感头脱敏**（`Cookie` / `Authorization`）与 **单条 Body 返回上限**。
- 一键复制 `stdio` 或 `http` 模式的 MCP JSON 配置：

```json
{
  "mcpServers": {
    "kite": {
      "command": "kite-cli",
      "args": ["mcp"]
    }
  }
}
```

- 自动检测本机客户端并一键安装 / 更新 Skill（或通过命令行执行：`kite skill install claude|codex|antigravity|cursor|all`）。

---

## 架构设计

Kite 将普通权限的桌面 UI 与特权网络内核分离：关闭窗口不会中断代理服务，首次完成特权 Helper 安装后，日常开关 TUN 无需反复弹出提权确认。

```mermaid
flowchart LR
    subgraph User["普通权限用户态"]
        GUI["kite (GUI + 托盘)<br/>mygo WebView · React/TS<br/>订阅与配置管理"]
    end

    IPC["本地 IPC<br/>macOS/Linux: Unix Socket<br/>Windows: Named Pipe"]

    subgraph Priv["特权常驻守护进程 / 服务"]
        Helper["kite-helper<br/>macOS LaunchDaemon · Windows SCM · Linux systemd<br/>内嵌 sing-box 内核 · TUN · TrafficManager"]
    end

    GUI <--> IPC <--> Helper
```

- **`kite`**（`cmd/kite`）：普通权限桌面应用，承载 WebView 界面、原生菜单栏 / 系统托盘控制、订阅引擎与配置管理。
- **`kite-helper`**（`cmd/kite-helper`）：特权后台守护进程（macOS `launchd` LaunchDaemon / Windows SCM 服务 / Linux `systemd` 服务），内嵌 `sing-box` 内核，负责 TUN 设备管理、内核生命周期与实时流量遥测。

---

## Kite Router（OpenWrt / Linux 路由器版 Alpha）

`cmd/kite-router` 提供面向 OpenWrt / Linux 路由器的轻量无头守护进程（`CGO_ENABLED=0` 纯 Go 静态二进制，内嵌 `sing-box`）：

- **透明代理与硬件卸载**：`iptables` `TPROXY` 仅挂载 `mangle PREROUTING -i <lanIface>`（不碰 `OUTPUT`），配合 `route.default_mark = 255` 防回环；存在 `/etc/kite/cn-ipv4.txt` 时自动批量导入 `ipset kite_cn`，使国内直连直接在内核层走硬件 NAT 卸载。
- **DNS 分流与防泄漏**：通过 `dnsmasq` drop-in 转发至本机 `dns-in`（`:1053`），仅启用 IPv4 FakeIP（`198.18.0.0/15`）并屏蔽代理域名 `AAAA` 记录。
- **低内存与高性能调优**：默认 `GOMEMLIMIT=45MiB` / `GOGC=20`、惰性初始化 MITM 缓冲、`2048` 条 DNS 缓存，启动时自动将 UDP `rmem_max` / `wmem_max` 调至 `4 MB`。在 GL-MT3600BE（`481 MB` 内存）实测稳态 RSS **`34–38 MB`**、4 并发 QUIC 压测峰值 `VmHWM` **`69 MB`**。
- **内置单页 WebUI 与自动更新**：内置 UUID Token 鉴权的 WebUI 与 REST API（支持 `Bearer` / `?token=`），订阅每 6 小时自动校验并原子热重载，附带 OpenWrt `procd` 启动脚本（`scripts/router/kite-router.init`）。

```bash
# 交叉编译 linux/arm64 静态二进制（保留全协议含 WireGuard）
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOEXPERIMENT=nojsonv2 \
  go build -trimpath -ldflags="-s -w -checklinkname=0" \
  -tags "with_quic,with_wireguard,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0" \
  -o build/kite-router-arm64 ./cmd/kite-router
```

---

## 开发与构建

### 环境要求

- **Go** `1.27.3+`
- **Node.js** `22+` 与 **pnpm**
- **[just](https://github.com/casey/just)** 任务运行器

### 克隆仓库

Kite 将维护版 `sing-box` 内核作为 Git Submodule 引入在 `third_party/sing-box`（通过 `go.mod` 中的 `replace` 关联），请使用 `--recurse-submodules` 克隆：

```bash
git clone --recurse-submodules https://github.com/rayz2099/kite.git
cd kite
```

如果此前未使用递归参数克隆，可执行以下命令补全子模块：

```bash
git submodule update --init --recursive
```

### 安装前端依赖

```bash
pnpm --dir frontend install
```

### 常用命令

```bash
# 启动开发模式（构建 kite-helper 并运行 `go tool mygo dev`）
just dev

# 运行 Go 测试套件（启用竞态检测）
just test

# 对 GUI 与内嵌 sing-box 包执行 Go vet 检查
just vet

# 构建特权 Helper 二进制 -> build/kite-helper
just build-helper

# 构建前端静态资源与 GUI 二进制 -> build/kite
just build-gui

# 同时构建 Helper 与 GUI 二进制
just build
```

> **关于 `third_party/sing-box` 的说明**：`kite-helper` 直接针对 `third_party/sing-box` 子模块（`https://github.com/rayz2099/sing-box.git`）编译，并使用 `justfile` 中定义的 `GOEXPERIMENT=nojsonv2` 及必需的 `sing-box` 构建 tags。在运行 `just test`、`just build-helper` 或 `just dev` 之前，请确保子模块已初始化。

---

## 目录结构

```text
.
├── cmd/
│   ├── kite/              # 桌面 GUI、系统托盘与无头 CLI 入口
│   ├── kite-cli/          # 纯 Go 控制台 CLI 入口（Windows / 无头环境）
│   ├── kite-helper/       # 内嵌 sing-box 的特权 Helper 守护进程
│   └── kite-router/       # 轻量 OpenWrt/Linux TPROXY 路由器守护进程（Alpha）
├── internal/
│   ├── app/               # 纯 Go 应用服务层
│   ├── cli/               # Cobra CLI 命令树、格式化输出与单测
│   ├── desktop/           # mygo 系统托盘与原生桌面适配
│   ├── core/              # 内嵌 sing-box 生命周期与动态网卡路由
│   ├── agent/             # 双模 MCP 服务端（stdio + HTTP）、安全策略与内置 SKILL.md
│   ├── mitm/              # Root CA、内存抓包缓冲、HTTP 重写与 gRPC/Protobuf 解码
│   ├── helper/            # Helper 安装、管理与 IPC 服务端
│   ├── ipc/               # 本地 IPC 协议与传输层
│   ├── profile/           # 配置存储、Draft/Apply 状态与本地覆盖
│   ├── router/            # 路由器配置合成、TPROXY/ipset/dnsmasq、WebUI 与守护进程
│   └── subscription/      # 纯 Go 订阅拉取与解析引擎
├── frontend/              # React 19 + TypeScript + Tailwind CSS v4 前端
├── scripts/router/        # OpenWrt procd 启动脚本
├── skills/kite/           # 标准 Agent Skill 目录（支持 `bunx skills add rayz2099/kite`）
├── resources/             # 应用图标、托盘图标与内嵌资源
└── third_party/sing-box/  # 内嵌 sing-box 内核（Git Submodule）
```

---

## 开源协议

基于 [MIT License](./LICENSE) 开源。
