//go:build with_gvisor

package tap

import (
	"os"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

var _ stack.LinkEndpoint = (*fdEndpoint)(nil)

type fdEndpoint struct {
	fd         int
	file       *os.File
	mtu        uint32
	linkAddr   tcpip.LinkAddress
	dispatcher stack.NetworkDispatcher
	done       chan struct{}
}

func newFDEndpoint(fd int, mtu uint32, linkAddr tcpip.LinkAddress) *fdEndpoint {
	return &fdEndpoint{
		fd:       fd,
		file:     os.NewFile(uintptr(fd), "tap"),
		mtu:      mtu,
		linkAddr: linkAddr,
		done:     make(chan struct{}),
	}
}

func (ep *fdEndpoint) MTU() uint32 {
	return ep.mtu
}

func (ep *fdEndpoint) SetMTU(mtu uint32) {
	ep.mtu = mtu
}

func (ep *fdEndpoint) MaxHeaderLength() uint16 {
	return 0
}

func (ep *fdEndpoint) LinkAddress() tcpip.LinkAddress {
	return ep.linkAddr
}

func (ep *fdEndpoint) SetLinkAddress(addr tcpip.LinkAddress) {
	ep.linkAddr = addr
}

func (ep *fdEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityRXChecksumOffload
}

func (ep *fdEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	ep.dispatcher = dispatcher
}

func (ep *fdEndpoint) IsAttached() bool {
	return ep.dispatcher != nil
}

func (ep *fdEndpoint) Wait() {
	if ep.done != nil {
		<-ep.done
	}
}

func (ep *fdEndpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}

func (ep *fdEndpoint) AddHeader(*stack.PacketBuffer) {
}

func (ep *fdEndpoint) ParseHeader(*stack.PacketBuffer) bool {
	return true
}

func (ep *fdEndpoint) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	var written int
	for _, pkt := range list.AsSlice() {
		slices := pkt.AsSlices()
		var totalLen int
		for _, s := range slices {
			totalLen += len(s)
		}
		buf := make([]byte, 0, totalLen)
		for _, s := range slices {
			buf = append(buf, s...)
		}
		_, err := ep.file.Write(buf)
		if err != nil {
			return written, &tcpip.ErrAborted{}
		}
		written++
	}
	return written, nil
}

func (ep *fdEndpoint) startReadLoop() {
	go ep.readLoop()
}

func (ep *fdEndpoint) readLoop() {
	defer close(ep.done)
	buf := make([]byte, header.EthernetMinimumSize+int(ep.mtu))
	for {
		n, err := ep.file.Read(buf)
		if err != nil {
			return
		}
		if n < header.EthernetMinimumSize {
			continue
		}
		if ep.dispatcher == nil {
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(buf[:n]),
		})
		ep.dispatcher.DeliverNetworkPacket(0, pkt)
		pkt.DecRef()
	}
}

func (ep *fdEndpoint) Close() {
	ep.file.Close()
}

func (ep *fdEndpoint) SetOnCloseAction(func()) {
}
