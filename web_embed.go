package daednext

import "embed"

// WebFS embeds the standalone modern web dashboard into a single Go binary.
//
//go:embed web htdocs/luci-static/resources/daestudio deploy/openwrt deploy/runtime/dae-core.json
var WebFS embed.FS
