<p align="center">
  <img src="resources/icon.png" alt="Kite" width="96" height="96" />
</p>

<h1 align="center">Kite</h1>

<p align="center">
  A cross-platform <code>sing-box</code> desktop proxy client for <strong>macOS</strong>, <strong>Windows</strong>, and <strong>Linux</strong>.<br />
  Built with Go (<a href="https://github.com/egoist/mygo">mygo</a>), React, TypeScript, Tailwind CSS, and an embedded <code>sing-box</code> core.
</p>

<p align="center">

English | [简体中文](./README.zh-CN.md)

</p>

---

## Features

- **Surge-Inspired Apple Liquid Glass UI**
  Native macOS `VibrancyGlass` and Windows Acrylic materials, grouped sidebar navigation, top floating `System Proxy` and `TUN Mode` toggles, Light/Dark themes with system-following EN/ZH localization, and a transparent monochrome Menu Bar / System Tray icon.

- **Local-First Proxy Takeover**
  Independent `TUN` and `System Proxy` toggles with a configurable `Mixed Port` (default `1088`). Local proxy settings always override subscription defaults, and `TUN` toggling is lossless without discarding your active profile state.

- **Live Activity Telemetry**
  Real-time upload and download throughput with SVG sparklines, active connection inspection, Direct vs. Proxy traffic split, and `Client / Domain / Policy` breakdown powered by `sing-box` `TrafficManager`.

- **Pure-Go Subscription Engine**
  Fetches subscriptions over HTTP/HTTPS (Direct or via Proxy) as well as local files. Natively parses Clash YAML, `ss://`, `vmess://`, `vless://`, `trojan://`, `hysteria2://`, `anytls://`, and native `sing-box` JSON using a safe **Draft -> Validate -> Atomic Apply** workflow that never interrupts a running core on invalid configs.

- **Smart Dynamic Interface Routing**
  Supports `auto:wireguard`, `auto:tailscale`, and `auto:cidr:<CIDR>` in outbound `bind_interface`, with automatic background interface detection and core hot-reload whenever VPN `utun` interface numbers change.

- **Release Updates & Diagnostics**
  Built-in GitHub Releases update check, structured file logging, and one-click privileged Helper installation and lifecycle management.

---

## Architecture

Kite separates the unprivileged desktop UI from the privileged network core so that closing the window keeps your proxy running and toggling TUN requires no repeated elevation prompts after initial setup.

```mermaid
flowchart LR
    subgraph User["Unprivileged User Space"]
        GUI["kite (GUI + Tray)<br/>mygo WebView · React/TS<br/>Subscriptions & Profiles"]
    end

    IPC["Local IPC<br/>macOS/Linux: Unix Socket<br/>Windows: Local Transport"]

    subgraph Priv["Privileged Daemon / Service"]
        Helper["kite-helper<br/>macOS LaunchDaemon · Windows Service<br/>Embedded sing-box Core · TUN · TrafficManager"]
    end

    GUI <--> IPC <--> Helper
```

- **`kite`** (`cmd/kite`): Standard-privilege desktop app hosting the WebView UI, native Menu Bar / System Tray controls, subscription engine, and profile management.
- **`kite-helper`** (`cmd/kite-helper`): Privileged background daemon (macOS `launchd` LaunchDaemon / Windows Service) embedding the `sing-box` core, owning TUN device setup, core lifecycle, and live telemetry.

---

## Development & Build

### Prerequisites

- **Go** `1.27.3+`
- **Node.js** `22+` and **pnpm**
- **[just](https://github.com/casey/just)** command runner

### Clone

Kite embeds its maintained `sing-box` core as a Git submodule at `third_party/sing-box` (wired via `replace` in `go.mod`). Clone with `--recurse-submodules`:

```bash
git clone --recurse-submodules https://github.com/rayz2099/kite.git
cd kite
```

If you already cloned without submodules:

```bash
git submodule update --init --recursive
```

### Install Frontend Dependencies

```bash
pnpm --dir frontend install
```

### Common Commands

```bash
# Start development mode (builds kite-helper and runs `go tool mygo dev`)
just dev

# Run Go test suites (with race detector)
just test

# Run Go vet across GUI and embedded sing-box packages
just vet

# Build the privileged helper binary -> build/kite-helper
just build-helper

# Build frontend assets and GUI binary -> build/kite
just build-gui

# Build both helper and GUI binaries
just build
```

> **Note on `third_party/sing-box`**: `kite-helper` compiles directly against the `third_party/sing-box` submodule (`https://github.com/rayz2099/sing-box.git`) using `GOEXPERIMENT=nojsonv2` and the required `sing-box` build tags defined in `justfile`. Keep the submodule initialized before running `just test`, `just build-helper`, or `just dev`.

---

## Project Layout

```text
.
├── cmd/
│   ├── kite/              # Desktop GUI & tray entrypoint
│   └── kite-helper/       # Privileged helper daemon embedding sing-box
├── internal/
│   ├── app/               # Application service & mygo bindings
│   ├── core/              # Embedded sing-box lifecycle & dynamic interface routing
│   ├── helper/            # Helper installation, management & IPC server
│   ├── ipc/               # Local IPC protocol & transport
│   ├── profile/           # Profile storage, Draft/Apply state & local overrides
│   └── subscription/      # Pure-Go subscription fetcher & parser
├── frontend/              # React 19 + TypeScript + Tailwind CSS v4 UI
├── resources/             # App icon, tray icon & embedded assets
└── third_party/sing-box/  # Embedded sing-box core (Git submodule)
```

---

## License

Licensed under the [MIT License](./LICENSE).
