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

---

## 核心特性

- **本地优先的 TUN 与系统代理接管**
  提供独立的 `TUN` 与 `System Proxy` 开关及可配置的 `Mixed Port`（默认 `1088`）。本地代理参数始终覆盖订阅默认配置，切换 `TUN` 无损生效，不会丢弃当前已应用的配置状态。

- **内嵌 `sing-box` 内核与特权 Helper 进程隔离**
  将内嵌 `sing-box` 内核托管于独立特权守护进程（macOS `launchd` LaunchDaemon / Windows Service）。首次安装授权一次，日常开关 TUN 零弹窗，关闭界面窗口后代理连接持续运行不断网。

- **纯 Go 订阅引擎**
  支持通过 HTTP/HTTPS（直连或经由代理）及本地文件拉取订阅，原生解析 Clash YAML、SIP008、各类节点 URI（`ss://`、`vmess://`、`vless://`、`trojan://`、`hysteria2://`、`anytls://`）以及原生 `sing-box` JSON，内置信息节点过滤与 **草稿（Draft）-> 校验（Validate）-> 原子应用（Atomic Apply）** 流程，非法配置绝不中断运行中的内核。

- **智能动态网卡路由**
  在出站 `bind_interface` 中支持 `auto:wireguard`、`auto:tailscale` 与 `auto:cidr:<CIDR>`，后台自动探测活动网卡并在 VPN `utun` 网卡编号变化时热重载内核。

- **实时活动与流量遥测**
  基于 `sing-box` `TrafficManager` 驱动，实时采集上下行速率、活跃连接、直连与代理流量分布，以及按 `Client / Domain / Policy` 维度的流量统计。

- **跨平台原生安装包、更新与诊断**
  提供 macOS（`.dmg`）、Windows（NSIS `-setup.exe`）与 Linux（`.deb`）原生安装包，内置 GitHub Releases 版本更新检测与结构化文件日志诊断。

---

## 架构设计

Kite 将普通权限的桌面 UI 与特权网络内核分离：关闭窗口不会中断代理服务，首次完成特权 Helper 安装后，日常开关 TUN 无需反复弹出提权确认。

```mermaid
flowchart LR
    subgraph User["普通权限用户态"]
        GUI["kite (GUI + 托盘)<br/>mygo WebView · React/TS<br/>订阅与配置管理"]
    end

    IPC["本地 IPC<br/>macOS/Linux: Unix Socket<br/>Windows: 本地传输通道"]

    subgraph Priv["特权常驻守护进程 / 服务"]
        Helper["kite-helper<br/>macOS LaunchDaemon · Windows Service<br/>内嵌 sing-box 内核 · TUN · TrafficManager"]
    end

    GUI <--> IPC <--> Helper
```

- **`kite`**（`cmd/kite`）：普通权限桌面应用，承载 WebView 界面、原生菜单栏 / 系统托盘控制、订阅引擎与配置管理。
- **`kite-helper`**（`cmd/kite-helper`）：特权后台守护进程（macOS `launchd` LaunchDaemon / Windows Service），内嵌 `sing-box` 内核，负责 TUN 设备管理、内核生命周期与实时流量遥测。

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
│   ├── kite/              # 桌面 GUI 与系统托盘入口
│   └── kite-helper/       # 内嵌 sing-box 的特权 Helper 守护进程
├── internal/
│   ├── app/               # 应用服务层与 mygo 绑定
│   ├── core/              # 内嵌 sing-box 生命周期与动态网卡路由
│   ├── helper/            # Helper 安装、管理与 IPC 服务端
│   ├── ipc/               # 本地 IPC 协议与传输层
│   ├── profile/           # 配置存储、Draft/Apply 状态与本地覆盖
│   └── subscription/      # 纯 Go 订阅拉取与解析引擎
├── frontend/              # React 19 + TypeScript + Tailwind CSS v4 前端
├── resources/             # 应用图标、托盘图标与内嵌资源
└── third_party/sing-box/  # 内嵌 sing-box 内核（Git Submodule）
```

---

## 开源协议

基于 [MIT License](./LICENSE) 开源。
