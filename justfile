singbox_tags := "with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_ccm,with_ocm,badlinkname,tfogo_checklinkname0"
singbox_ldflags := "-checklinkname=0"

test:
    go test -race ./internal/ipc/... ./internal/helper/... ./internal/subscription/... ./internal/profile/... ./internal/app/...
    GOEXPERIMENT=nojsonv2 go test -race -ldflags='{{singbox_ldflags}}' -tags '{{singbox_tags}}' ./internal/core/...

vet:
    go vet ./cmd/kite ./internal/ipc/... ./internal/helper/... ./internal/subscription/... ./internal/profile/... ./internal/app/...
    GOEXPERIMENT=nojsonv2 go vet -tags '{{singbox_tags}}' ./cmd/kite-helper ./internal/core/...

build-helper:
    mkdir -p build
    GOEXPERIMENT=nojsonv2 go build -ldflags='{{singbox_ldflags}}' -tags '{{singbox_tags}}' -o build/kite-helper ./cmd/kite-helper

build-gui:
    pnpm --dir frontend build
    mkdir -p build
    go build -o build/kite ./cmd/kite

dev: build-helper
    go tool mygo dev

build: build-helper build-gui
