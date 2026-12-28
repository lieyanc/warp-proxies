package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	masqueNICID = tcpip.NICID(1)

	masqueTCPRXMin = 4 << 10
	masqueTCPRXDef = 2 << 20
	masqueTCPRXMax = 8 << 20
	masqueTCPTXMin = 4 << 10
	masqueTCPTXDef = 1 << 20
	masqueTCPTXMax = 4 << 20
)

// masqueStack is a lightweight userspace TCP/IP stack backed by sing-box's gVisor
// implementation. Outbound IP packets are emitted on the outbound channel for the
// MASQUE Connect-IP tunnel, and inbound IP packets are injected via DeliverPacket.
type masqueStack struct {
	ipStack      *stack.Stack
	mtu          uint32
	outbound     chan *stack.PacketBuffer
	done         chan struct{}
	closeOnce    sync.Once
	dispatcher   stack.NetworkDispatcher
	inet4Address netip.Addr
	inet6Address netip.Addr
}

func newMASQUEStack(addresses []netip.Prefix, mtu uint32) (*masqueStack, error) {
	if mtu == 0 {
		mtu = 1280
	}
	ms := &masqueStack{
		mtu:      mtu,
		outbound: make(chan *stack.PacketBuffer, 256),
		done:     make(chan struct{}),
	}

	ipStack := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	if tcpipErr := ipStack.CreateNIC(masqueNICID, (*masqueLinkEndpoint)(ms)); tcpipErr != nil {
		ipStack.Close()
		return nil, fmt.Errorf("create gvisor NIC: %s", tcpipErr)
	}

	ipStack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: masqueNICID},
		{Destination: header.IPv6EmptySubnet, NIC: masqueNICID},
	})

	sack := tcpip.TCPSACKEnabled(true)
	_ = ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	_ = ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate)
	rxBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: masqueTCPRXMin, Default: masqueTCPRXDef, Max: masqueTCPRXMax}
	_ = ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &rxBuf)
	txBuf := tcpip.TCPSendBufferSizeRangeOption{Min: masqueTCPTXMin, Default: masqueTCPTXDef, Max: masqueTCPTXMax}
	_ = ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &txBuf)

	for _, prefix := range addresses {
		addr := prefix.Addr().Unmap()
		protoAddr := tcpip.ProtocolAddress{
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   tcpip.AddrFromSlice(addr.AsSlice()),
				PrefixLen: prefix.Bits(),
			},
		}
		if addr.Is4() {
			ms.inet4Address = addr
			protoAddr.Protocol = ipv4.ProtocolNumber
		} else {
			ms.inet6Address = addr
			protoAddr.Protocol = ipv6.ProtocolNumber
		}
		if tcpipErr := ipStack.AddProtocolAddress(masqueNICID, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
			ipStack.Close()
			return nil, fmt.Errorf("add gvisor address %s: %s", prefix, tcpipErr)
		}
	}

	if !ms.inet4Address.IsValid() && !ms.inet6Address.IsValid() {
		ipStack.Close()
		return nil, errors.New("masque stack requires at least one IPv4 or IPv6 address")
	}

	ms.ipStack = ipStack
	return ms, nil
}

func (s *masqueStack) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	destAddr := destination.Addr.Unmap()
	remote := tcpip.FullAddress{
		NIC:  masqueNICID,
		Port: destination.Port,
		Addr: tcpip.AddrFromSlice(destAddr.AsSlice()),
	}
	bind, networkProto, err := s.localBindFor(destAddr.Is4())
	if err != nil {
		return nil, err
	}

	switch N.NetworkName(network) {
	case N.NetworkTCP:
		return dialMASQUETCP(ctx, s.ipStack, bind, remote, networkProto)
	case N.NetworkUDP:
		return gonet.DialUDP(s.ipStack, &bind, &remote, networkProto)
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (s *masqueStack) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	isV4 := true
	if destination.Addr.IsValid() {
		isV4 = destination.Addr.Unmap().Is4()
	} else if !s.inet4Address.IsValid() && s.inet6Address.IsValid() {
		isV4 = false
	}
	bind, networkProto, err := s.localBindFor(isV4)
	if err != nil {
		return nil, err
	}
	return gonet.DialUDP(s.ipStack, &bind, nil, networkProto)
}

func (s *masqueStack) localBindFor(isV4 bool) (tcpip.FullAddress, tcpip.NetworkProtocolNumber, error) {
	if isV4 {
		if !s.inet4Address.IsValid() {
			return tcpip.FullAddress{}, 0, E.New("missing IPv4 local address")
		}
		return tcpip.FullAddress{
			NIC:  masqueNICID,
			Addr: tcpip.AddrFromSlice(s.inet4Address.AsSlice()),
		}, header.IPv4ProtocolNumber, nil
	}
	if !s.inet6Address.IsValid() {
		return tcpip.FullAddress{}, 0, E.New("missing IPv6 local address")
	}
	return tcpip.FullAddress{
		NIC:  masqueNICID,
		Addr: tcpip.AddrFromSlice(s.inet6Address.AsSlice()),
	}, header.IPv6ProtocolNumber, nil
}

// ReadPacket reads the next outbound IP packet produced by the gVisor stack into dst.
func (s *masqueStack) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-s.done:
		return 0, os.ErrClosed
	case pkt, ok := <-s.outbound:
		if !ok {
			return 0, os.ErrClosed
		}
		defer pkt.DecRef()
		var n int
		for _, view := range pkt.AsSlices() {
			n += copy(dst[n:], view)
		}
		return n, nil
	}
}

// DeliverPacket injects an inbound IP packet received from the MASQUE tunnel into gVisor.
func (s *masqueStack) DeliverPacket(pkt []byte) {
	if len(pkt) == 0 || s.dispatcher == nil {
		return
	}
	select {
	case <-s.done:
		return
	default:
	}

	var proto tcpip.NetworkProtocolNumber
	switch header.IPVersion(pkt) {
	case header.IPv4Version:
		proto = header.IPv4ProtocolNumber
	case header.IPv6Version:
		proto = header.IPv6ProtocolNumber
	default:
		return
	}

	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pkt),
	})
	s.dispatcher.DeliverNetworkPacket(proto, pb)
	pb.DecRef()
}

func (s *masqueStack) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.ipStack.Close()
		for _, ep := range s.ipStack.CleanupEndpoints() {
			ep.Abort()
		}
		s.ipStack.Wait()
		for {
			select {
			case pkt := <-s.outbound:
				pkt.DecRef()
			default:
				return
			}
		}
	})
	return nil
}

func dialMASQUETCP(ctx context.Context, s *stack.Stack, localAddr, remoteAddr tcpip.FullAddress, network tcpip.NetworkProtocolNumber) (*gonet.TCPConn, error) {
	var wq waiter.Queue
	ep, tcpipErr := s.NewEndpoint(tcp.ProtocolNumber, network, &wq)
	if tcpipErr != nil {
		return nil, errors.New(tcpipErr.String())
	}

	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&waitEntry)
	defer wq.EventUnregister(&waitEntry)

	select {
	case <-ctx.Done():
		ep.Close()
		return nil, ctx.Err()
	default:
	}

	if localAddr != (tcpip.FullAddress{}) {
		if bindErr := ep.Bind(localAddr); bindErr != nil {
			ep.Close()
			return nil, fmt.Errorf("ep.Bind(%+v) = %s", localAddr, bindErr)
		}
	}

	connErr := ep.Connect(remoteAddr)
	if _, ok := connErr.(*tcpip.ErrConnectStarted); ok {
		select {
		case <-ctx.Done():
			ep.Close()
			return nil, ctx.Err()
		case <-notifyCh:
		}
		connErr = ep.LastError()
	}
	if connErr != nil {
		ep.Close()
		remoteIP, _ := netip.AddrFromSlice(remoteAddr.Addr.AsSlice())
		return nil, &net.OpError{
			Op:   "connect",
			Net:  "tcp",
			Addr: M.SocksaddrFromNetIP(netip.AddrPortFrom(remoteIP, remoteAddr.Port)).TCPAddr(),
			Err:  errors.New(connErr.String()),
		}
	}

	ep.SocketOptions().SetKeepAlive(true)
	return gonet.NewTCPConn(&wq, ep), nil
}

var _ stack.LinkEndpoint = (*masqueLinkEndpoint)(nil)

type masqueLinkEndpoint masqueStack

func (ep *masqueLinkEndpoint) MTU() uint32                                { return ep.mtu }
func (ep *masqueLinkEndpoint) SetMTU(mtu uint32)                          { ep.mtu = mtu }
func (ep *masqueLinkEndpoint) MaxHeaderLength() uint16                    { return 0 }
func (ep *masqueLinkEndpoint) LinkAddress() tcpip.LinkAddress             { return "" }
func (ep *masqueLinkEndpoint) SetLinkAddress(addr tcpip.LinkAddress)      {}
func (ep *masqueLinkEndpoint) Capabilities() stack.LinkEndpointCapabilities { return stack.CapabilityRXChecksumOffload }
func (ep *masqueLinkEndpoint) Attach(dispatcher stack.NetworkDispatcher)  { ep.dispatcher = dispatcher }
func (ep *masqueLinkEndpoint) IsAttached() bool                           { return ep.dispatcher != nil }
func (ep *masqueLinkEndpoint) Wait()                                      {}
func (ep *masqueLinkEndpoint) ARPHardwareType() header.ARPHardwareType    { return header.ARPHardwareNone }
func (ep *masqueLinkEndpoint) AddHeader(*stack.PacketBuffer)              {}
func (ep *masqueLinkEndpoint) ParseHeader(*stack.PacketBuffer) bool       { return true }
func (ep *masqueLinkEndpoint) Close()                                     {}
func (ep *masqueLinkEndpoint) SetOnCloseAction(func())                    {}

func (ep *masqueLinkEndpoint) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	for _, pkt := range list.AsSlice() {
		select {
		case <-ep.done:
			return 0, &tcpip.ErrClosedForSend{}
		default:
		}
		pkt.IncRef()
		select {
		case <-ep.done:
			pkt.DecRef()
			return 0, &tcpip.ErrClosedForSend{}
		case ep.outbound <- pkt:
		default:
			// Drop on TX ring overflow so gVisor TCP/UDP congestion control backs off cleanly.
			pkt.DecRef()
		}
	}
	return list.Len(), nil
}
