//go:build with_gvisor

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/protocol/tap"
)

func registerTapInbound(registry *inbound.Registry) {
	tap.RegisterInbound(registry)
}
