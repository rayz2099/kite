singbox_tags := "with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_ccm,with_ocm,badlinkname,tfogo_checklinkname0"
singbox_ldflags := "-checklinkname=0"

test:
    go test -race ./internal/ipc/... ./internal/helper/... ./internal/subscription/... ./internal/profile/... ./internal/rule/... ./internal/dns/... ./internal/ruleset/... ./internal/mitm/... ./internal/agent/... ./internal/logging/... ./internal/app/... ./internal/desktop/... ./internal/cli/...
    GOEXPERIMENT=nojsonv2 go test -race -ldflags='{{singbox_ldflags}}' -tags '{{singbox_tags}}' ./internal/core/...

vet:
    go vet ./cmd/kite ./cmd/kite-cli ./internal/ipc/... ./internal/helper/... ./internal/subscription/... ./internal/profile/... ./internal/rule/... ./internal/dns/... ./internal/ruleset/... ./internal/mitm/... ./internal/agent/... ./internal/logging/... ./internal/app/... ./internal/desktop/... ./internal/cli/...
    GOEXPERIMENT=nojsonv2 go vet -tags '{{singbox_tags}}' ./cmd/kite-helper ./internal/core/...

build-cli:
    mkdir -p build
    go build -o build/kite-cli ./cmd/kite-cli

build-helper:
    #!/usr/bin/env bash
    set -euo pipefail
    goos="$(go env GOOS)"
    goarch="$(go env GOARCH)"
    ext=""
    if [[ "${goos}" == "windows" ]]; then ext=".exe"; fi
    mkdir -p build "resources/${goos}-${goarch}"
    GOEXPERIMENT=nojsonv2 go build -ldflags='{{singbox_ldflags}}' -tags '{{singbox_tags}}' -o "build/kite-helper${ext}" ./cmd/kite-helper
    cp "build/kite-helper${ext}" "resources/${goos}-${goarch}/kite-helper${ext}"

build-gui:
    pnpm --dir frontend build
    mkdir -p build
    go build -o build/kite ./cmd/kite

dev: build-helper
    go tool mygo dev

build: build-helper build-gui
