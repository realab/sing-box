//go:build !with_gvisor

package include

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

func registerTapInbound(registry *inbound.Registry) {
	inbound.Register[option.TapInboundOptions](registry, C.TypeTap, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TapInboundOptions) (adapter.Inbound, error) {
		return nil, E.New(`TAP is not included in this build, rebuild with -tags with_gvisor`)
	})
}
