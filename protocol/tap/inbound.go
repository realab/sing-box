//go:build with_gvisor

package tap

import (
	"context"
	"crypto/rand"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/ethernet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/arp"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.TapInboundOptions](registry, C.TypeTap, NewInbound)
}

type Inbound struct {
	tag        string
	ctx        context.Context
	router     adapter.Router
	logger     log.ContextLogger
	fd         int
	addresses  []netip.Prefix
	linkAddr   tcpip.LinkAddress
	mtu        uint32
	udpTimeout time.Duration
	stack      *stack.Stack
	endpoint   *fdEndpoint
}

const defaultNIC tcpip.NICID = 1

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TapInboundOptions) (adapter.Inbound, error) {
	if options.Fd <= 0 {
		return nil, E.New("missing fd")
	}
	mtu := options.MTU
	if mtu == 0 {
		mtu = 1500
	}
	var linkAddr tcpip.LinkAddress
	if options.MacAddress != "" {
		mac, err := parseMACAddress(options.MacAddress)
		if err != nil {
			return nil, E.Cause(err, "parse mac_address")
		}
		linkAddr = tcpip.LinkAddress(mac)
	} else {
		mac, err := generateMACAddress()
		if err != nil {
			return nil, E.Cause(err, "generate mac address")
		}
		linkAddr = tcpip.LinkAddress(mac)
	}
	var udpTimeout time.Duration
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	} else {
		udpTimeout = C.UDPTimeout
	}
	return &Inbound{
		tag:        tag,
		ctx:        ctx,
		router:     router,
		logger:     logger,
		fd:         options.Fd,
		addresses:  options.Address,
		linkAddr:   linkAddr,
		mtu:        mtu,
		udpTimeout: udpTimeout,
	}, nil
}

func (t *Inbound) Type() string {
	return C.TypeTap
}

func (t *Inbound) Tag() string {
	return t.tag
}

func (t *Inbound) Start(stage adapter.StartStage) error {
	switch stage {
	case adapter.StartStateStart:
		ep := newFDEndpoint(t.fd, t.mtu, t.linkAddr)
		t.endpoint = ep
		ethEndpoint := ethernet.New(ep)
		ipStack, err := t.createStack(ethEndpoint)
		if err != nil {
			return E.Cause(err, "create gvisor stack")
		}
		var (
			inet4Address netip.Addr
			inet6Address netip.Addr
		)
		for _, prefix := range t.addresses {
			addr := tun.AddressFromAddr(prefix.Addr())
			protoAddr := tcpip.ProtocolAddress{
				AddressWithPrefix: tcpip.AddressWithPrefix{
					Address:   addr,
					PrefixLen: prefix.Bits(),
				},
			}
			if prefix.Addr().Is4() {
				inet4Address = prefix.Addr()
				protoAddr.Protocol = ipv4.ProtocolNumber
			} else {
				inet6Address = prefix.Addr()
				protoAddr.Protocol = ipv6.ProtocolNumber
			}
			gErr := ipStack.AddProtocolAddress(defaultNIC, protoAddr, stack.AddressProperties{})
			if gErr != nil {
				return E.New("add protocol address ", protoAddr.AddressWithPrefix, ": ", gErr.String())
			}
		}
		ipStack.SetTransportProtocolHandler(tcp.ProtocolNumber, tun.NewTCPForwarder(t.ctx, ipStack, t).HandlePacket)
		ipStack.SetTransportProtocolHandler(udp.ProtocolNumber, tun.NewUDPForwarder(t.ctx, ipStack, t, t.udpTimeout).HandlePacket)
		icmpForwarder := tun.NewICMPForwarder(t.ctx, ipStack, t, t.udpTimeout)
		icmpForwarder.SetLocalAddresses(inet4Address, inet6Address)
		ipStack.SetTransportProtocolHandler(icmp.ProtocolNumber4, icmpForwarder.HandlePacket)
		ipStack.SetTransportProtocolHandler(icmp.ProtocolNumber6, icmpForwarder.HandlePacket)
		t.stack = ipStack
		t.logger.Info("started with fd ", t.fd, ", mtu ", t.mtu)
	case adapter.StartStatePostStart:
		t.endpoint.startReadLoop()
	}
	return nil
}

func (t *Inbound) createStack(ep stack.LinkEndpoint) (*stack.Stack, error) {
	ipStack := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
			arp.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})
	gErr := ipStack.CreateNICWithOptions(defaultNIC, ep, stack.NICOptions{})
	if gErr != nil {
		return nil, gonet.TranslateNetstackError(gErr)
	}
	ipStack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: defaultNIC},
		{Destination: header.IPv6EmptySubnet, NIC: defaultNIC},
	})
	gErr = ipStack.SetSpoofing(defaultNIC, true)
	if gErr != nil {
		return nil, gonet.TranslateNetstackError(gErr)
	}
	gErr = ipStack.SetPromiscuousMode(defaultNIC, true)
	if gErr != nil {
		return nil, gonet.TranslateNetstackError(gErr)
	}
	sOpt := tcpip.TCPSACKEnabled(true)
	ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &sOpt)
	mOpt := tcpip.TCPModerateReceiveBufferOption(true)
	ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &mOpt)
	return ipStack, nil
}

func (t *Inbound) Close() error {
	if t.endpoint != nil {
		t.endpoint.Close()
	}
	if t.stack != nil {
		t.stack.Close()
		for _, ep := range t.stack.CleanupEndpoints() {
			ep.Abort()
		}
		t.stack.Wait()
	}
	return nil
}

func (t *Inbound) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = t.tag
	metadata.InboundType = C.TypeTap
	metadata.Source = source
	metadata.Destination = destination

	t.logger.InfoContext(ctx, "inbound connection from ", metadata.Source)
	t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	t.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (t *Inbound) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = t.tag
	metadata.InboundType = C.TypeTap
	metadata.Source = source
	metadata.Destination = destination

	t.logger.InfoContext(ctx, "inbound packet connection from ", metadata.Source)
	t.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	t.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (t *Inbound) PrepareConnection(network string, source M.Socksaddr, destination M.Socksaddr, routeContext tun.DirectRouteContext, timeout time.Duration) (tun.DirectRouteDestination, error) {
	var ipVersion uint8
	if !destination.IsIPv6() {
		ipVersion = 4
	} else {
		ipVersion = 6
	}
	routeDestination, err := t.router.PreMatch(adapter.InboundContext{
		Inbound:     t.tag,
		InboundType: C.TypeTap,
		IPVersion:   ipVersion,
		Network:     network,
		Source:      source,
		Destination: destination,
	}, routeContext, timeout, false)
	if err != nil {
		return routeDestination, err
	}
	return routeDestination, nil
}

func parseMACAddress(s string) ([]byte, error) {
	hw, err := net.ParseMAC(s)
	if err != nil {
		return nil, err
	}
	if len(hw) != 6 {
		return nil, E.New("invalid MAC address length: ", len(hw))
	}
	return hw, nil
}

func generateMACAddress() ([]byte, error) {
	mac := make([]byte, 6)
	_, err := rand.Read(mac)
	if err != nil {
		return nil, err
	}
	mac[0] = (mac[0] | 0x02) & 0xfe // locally administered, unicast
	return mac, nil
}
