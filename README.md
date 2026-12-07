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

![Kite Activity](./docs/screenshots/activity-en.jpg)

---

## Features

- **Local-First TUN, System Proxy & Allow LAN Takeover**
  Independent `TUN`, `System Proxy`, and `Allow LAN` (`0.0.0.0`) toggles with a configurable `Mixed Port` (default `1088`). Local proxy settings always override subscription defaults, and toggling `TUN` preserves your active profile state losslessly.

- **Full macOS / Windows / Linux Privileged Helper Isolation**
  Runs an embedded `sing-box` core inside a dedicated privileged Helper daemon — macOS `launchd` LaunchDaemon, Windows SCM Service over Named Pipe IPC, and Linux `systemd` service installed via `pkexec` (with KDE/GNOME user-session system proxy integration). Requires one-time elevation during installation, eliminates repeated privilege prompts on daily TUN toggles, and keeps connections alive after closing the GUI window.

- **Built-In Zero-Config Rule / RuleSet / Split-DNS Engine**
  Includes curated routing presets (CN Direct, Private Direct, Block QUIC, AI Proxy, Ad Block), top-priority custom rules, and custom RuleSets. Caches `.srs` rule-set binaries locally with daily GitHub Actions `rulesets-latest` sync and a Direct/Proxy download detour toggle, alongside Split DoH DNS, custom Hosts overrides, and a one-click Kite Rules toggle for native `sing-box` JSON profiles.

- **Pure-Go Subscription Engine**
  Fetches subscriptions over HTTP/HTTPS (Direct or via Proxy) as well as local files. Natively parses Clash YAML, SIP008, URI schemes (`ss://`, `vmess://`, `vless://`, `trojan://`, `hysteria2://`, `anytls://`), and native `sing-box` JSON with automatic info-node filtering and a **Draft -> Validate -> Atomic Apply** workflow that never interrupts a running core on invalid configs.

- **Smart Dynamic Interface Routing**
  Supports `auto:wireguard`, `auto:tailscale`, and `auto:cidr:<CIDR>` in outbound `bind_interface`, with background interface detection and automatic core hot-reload whenever VPN `utun` interface indices change.

- **Real-Time Telemetry, Connections Inspector & Route Test**
  Powered by `sing-box` `TrafficManager` for live throughput, Direct vs. Proxy split, and `Client / Domain / Policy` breakdown. Includes a searchable Live Connections Inspector (active + 5-minute recent connections) with one-click Direct/Proxy/Reject rule creation, plus a live domain/IP Route & DNS Test matcher.

- **Cross-Platform Installers, SHA-256 Auto-Updater & Diagnostics**
  Ships native installers for macOS (`.dmg`), Windows (NSIS `-setup.exe`), and Linux (`.deb` / `.rpm`), with scheduled and manual in-app auto-updates verified by SHA-256 via GitHub Releases Atom feeds and structured file logging for diagnostics.

---

## CLI Control

Kite supports headless CLI control over every GUI capability without requiring the desktop window to be open (and automatically notifies a running GUI to refresh whenever state changes):

- **Linux**: uses `/usr/bin/kite` directly (`sudo kite helper install` works headlessly over SSH).
- **macOS**: run `/Applications/Kite.app/Contents/MacOS/Kite cli-install` once to link `/usr/local/bin/kite`.
- **Windows**: bundled with `kite-cli.exe` (console entrypoint) in the installer directory.

```bash
# Status, core lifecycle & routing modes
kite status
kite start | stop | restart
kite mode [rule|global|direct]
kite tun [on|off]
kite sysproxy [on|off]

# Subscriptions, policy groups, rules, DNS & rule-sets
kite sub list
kite sub add --name my-sub --url https://example.com/sub.json
kite sub refresh <id> && kite sub apply <id>
kite policy list | select <group> <outbound> | test <group>
kite rule list | test example.com --port 443
kite dns get | set --strategy prefer_ipv4
kite ruleset list | sync

# Machine-readable JSON output, logs, updates & shell completions
kite status -o json
kite logs --source helper --limit 100
kite update check | install
kite completion fish | source   # also supports zsh and bash
```

---

## Architecture

Kite separates the unprivileged desktop UI from the privileged network core so that closing the window keeps your proxy running and toggling TUN requires no repeated elevation prompts after initial setup.

```mermaid
flowchart LR
    subgraph User["Unprivileged User Space"]
        GUI["kite (GUI + Tray)<br/>mygo WebView · React/TS<br/>Subscriptions & Profiles"]
    end

    IPC["Local IPC<br/>macOS/Linux: Unix Socket<br/>Windows: Named Pipe"]

    subgraph Priv["Privileged Daemon / Service"]
        Helper["kite-helper<br/>macOS LaunchDaemon · Windows SCM · Linux systemd<br/>Embedded sing-box Core · TUN · TrafficManager"]
    end

    GUI <--> IPC <--> Helper
```

- **`kite`** (`cmd/kite`): Standard-privilege desktop app hosting the WebView UI, native Menu Bar / System Tray controls, subscription engine, and profile management.
- **`kite-helper`** (`cmd/kite-helper`): Privileged background daemon (macOS `launchd` LaunchDaemon / Windows SCM Service / Linux `systemd` service) embedding the `sing-box` core, owning TUN device setup, core lifecycle, and live telemetry.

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
│   ├── kite/              # Desktop GUI, tray & headless CLI entrypoint
│   ├── kite-cli/          # Standalone console CLI entrypoint (Windows/headless)
│   └── kite-helper/       # Privileged helper daemon embedding sing-box
├── internal/
│   ├── app/               # Pure-Go application service
│   ├── cli/               # Cobra CLI commands, formatters & tests
│   ├── desktop/           # mygo system tray & native desktop adapters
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
