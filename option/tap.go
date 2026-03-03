package option

import (
	"net/netip"

	"github.com/sagernet/sing/common/json/badoption"
)

type TapInboundOptions struct {
	Fd         int                              `json:"fd"`
	Address    badoption.Listable[netip.Prefix] `json:"address,omitempty"`
	MacAddress string                           `json:"mac_address,omitempty"`
	MTU        uint32                           `json:"mtu,omitempty"`
	UDPTimeout UDPTimeoutCompat                 `json:"udp_timeout,omitempty"`
	InboundOptions
}
