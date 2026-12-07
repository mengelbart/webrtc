// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/transport/v5/test"
	"github.com/pion/transport/v5/vnet"
	"github.com/pion/webrtc/v4/internal/roq"
	"github.com/pion/webrtc/v4/pkg/media"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testQUICStack is an in-memory QUICStack. It ignores the net.PacketConn, runs the TLS
// handshake over a pipe and carries DATAGRAMs and streams over channels.
type testQUICStack struct {
	pending chan *testQUICDial
	// maxDatagramSize makes SendDatagram reject larger payloads if not zero.
	maxDatagramSize int
	noDatagrams     bool
}

type testQUICDial struct {
	tlsConn net.Conn
	conn    *testQUICConn
}

func newTestQUICStack() *testQUICStack {
	return &testQUICStack{pending: make(chan *testQUICDial)}
}

func (s *testQUICStack) Dial(
	ctx context.Context, _ net.PacketConn, _ net.Addr, tlsConf *tls.Config, conf QUICConfig,
) (QUICConnection, error) {
	clientPipe, serverPipe := net.Pipe()
	client, server := newTestQUICConnPair(ctx, s, conf)
	select {
	case s.pending <- &testQUICDial{tlsConn: serverPipe, conn: server}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	tlsConn := tls.Client(clientPipe, tlsConf)
	defer func() { _ = clientPipe.Close() }()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	// The server confirms its side of the handshake, which fails if it rejects the client certificate.
	if _, err := tlsConn.Read(make([]byte, 1)); err != nil {
		return nil, err
	}
	client.state.TLS = tlsConn.ConnectionState()

	return client, nil
}

func (s *testQUICStack) Accept(
	ctx context.Context, _ net.PacketConn, tlsConf *tls.Config, _ QUICConfig,
) (QUICConnection, error) {
	var dial *testQUICDial
	select {
	case dial = <-s.pending:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	tlsConn := tls.Server(dial.tlsConn, tlsConf)
	defer func() { _ = dial.tlsConn.Close() }()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if _, err := tlsConn.Write([]byte{1}); err != nil {
		return nil, err
	}
	dial.conn.state.TLS = tlsConn.ConnectionState()

	return dial.conn, nil
}

type testQUICConn struct {
	stack     *testQUICStack
	peer      *testQUICConn
	state     QUICConnectionState
	datagrams chan []byte
	streams   chan QUICReceiveStream

	ctx    context.Context //nolint:containedctx
	cancel context.CancelCauseFunc

	closeOnce sync.Once
}

func newTestQUICConnPair(
	ctx context.Context, stack *testQUICStack, conf QUICConfig,
) (*testQUICConn, *testQUICConn) {
	ctx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	newConn := func() *testQUICConn {
		return &testQUICConn{
			stack:     stack,
			state:     QUICConnectionState{SupportsDatagrams: conf.EnableDatagrams && !stack.noDatagrams},
			datagrams: make(chan []byte, 256),
			streams:   make(chan QUICReceiveStream, 16),
			ctx:       ctx,
			cancel:    cancel,
		}
	}
	client, server := newConn(), newConn()
	client.peer, server.peer = server, client

	return client, server
}

var errTestQUICClosed = errors.New("test QUIC connection closed")

func (c *testQUICConn) SendDatagram(b []byte) error {
	if c.stack.maxDatagramSize > 0 && len(b) > c.stack.maxDatagramSize {
		return &QUICDatagramTooLargeError{MaxPayloadSize: c.stack.maxDatagramSize}
	}
	if c.ctx.Err() != nil {
		return errTestQUICClosed
	}
	select {
	case c.peer.datagrams <- append([]byte(nil), b...):
	default:
	}

	return nil
}

func (c *testQUICConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case b := <-c.datagrams:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, errTestQUICClosed
	}
}

type testQUICSendStream struct {
	*io.PipeWriter
}

func (s testQUICSendStream) CancelWrite(uint64) {
	_ = s.CloseWithError(errTestQUICClosed)
}

type testQUICReceiveStream struct {
	*io.PipeReader
}

func (s testQUICReceiveStream) CancelRead(uint64) {
	_ = s.CloseWithError(errTestQUICClosed)
}

func (c *testQUICConn) OpenUniStream(ctx context.Context) (QUICSendStream, error) {
	reader, writer := io.Pipe()
	select {
	case c.peer.streams <- testQUICReceiveStream{reader}:
		return testQUICSendStream{writer}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, errTestQUICClosed
	}
}

func (c *testQUICConn) AcceptUniStream(ctx context.Context) (QUICReceiveStream, error) {
	select {
	case stream := <-c.streams:
		return stream, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, errTestQUICClosed
	}
}

func (c *testQUICConn) CloseWithError(uint64, string) error {
	c.closeOnce.Do(func() { c.cancel(errTestQUICClosed) })

	return nil
}

func (c *testQUICConn) Context() context.Context {
	return c.ctx
}

func (c *testQUICConn) ConnectionState() QUICConnectionState {
	return c.state
}

func (c *testQUICConn) Stats() QUICConnectionStats {
	return QUICConnectionStats{}
}

type testQUICORTCStack struct {
	api      *API
	gatherer *ICEGatherer
	ice      *ICETransport
	quic     *QUICTransport
}

func newTestQUICORTCStack(t *testing.T, stack QUICStack, network *vnet.Net) *testQUICORTCStack {
	t.Helper()

	settingEngine := SettingEngine{}
	settingEngine.SetQUICStack(stack)
	settingEngine.SetNet(network)
	settingEngine.SetICETimeouts(time.Second, time.Second, 200*time.Millisecond)
	api := NewAPI(WithSettingEngine(settingEngine))
	gatherer, err := api.NewICEGatherer(ICEGatherOptions{})
	require.NoError(t, err)
	ice := api.NewICETransport(gatherer)
	quic, err := api.NewQUICTransport(ice, nil)
	require.NoError(t, err)

	return &testQUICORTCStack{api: api, gatherer: gatherer, ice: ice, quic: quic}
}

// newTestQUICORTCPair creates two stacks on a virtual network. The returned function stops both and the network.
func newTestQUICORTCPair(
	t *testing.T, stackA, stackB QUICStack,
) (*testQUICORTCStack, *testQUICORTCStack, func()) {
	t.Helper()

	wan, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "1.2.3.0/24", LoggerFactory: logging.NewDefaultLoggerFactory()})
	require.NoError(t, err)
	netA, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{"1.2.3.4"}})
	require.NoError(t, err)
	require.NoError(t, wan.AddNet(netA))
	netB, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{"1.2.3.5"}})
	require.NoError(t, err)
	require.NoError(t, wan.AddNet(netB))
	require.NoError(t, wan.Start())

	a, b := newTestQUICORTCStack(t, stackA, netA), newTestQUICORTCStack(t, stackB, netB)

	return a, b, func() {
		a.close(t)
		b.close(t)
		assert.NoError(t, wan.Stop())
	}
}

type testQUICSignal struct {
	candidates []ICECandidate
	ice        ICEParameters
	quic       QUICParameters
}

func (s *testQUICORTCStack) signal(t *testing.T) testQUICSignal {
	t.Helper()

	gatherFinished := make(chan struct{})
	s.gatherer.OnLocalCandidate(func(c *ICECandidate) {
		if c == nil {
			close(gatherFinished)
		}
	})
	require.NoError(t, s.gatherer.Gather())
	<-gatherFinished

	candidates, err := s.gatherer.GetLocalCandidates()
	require.NoError(t, err)
	iceParams, err := s.gatherer.GetLocalParameters()
	require.NoError(t, err)
	quicParams, err := s.quic.GetLocalParameters()
	require.NoError(t, err)

	return testQUICSignal{candidates: candidates, ice: iceParams, quic: quicParams}
}

func (s *testQUICORTCStack) startICE(remote testQUICSignal, role ICERole) error {
	if err := s.ice.SetRemoteCandidates(remote.candidates); err != nil {
		return err
	}

	return s.ice.Start(nil, remote.ice, &role)
}

func (s *testQUICORTCStack) close(t *testing.T) {
	t.Helper()

	assert.NoError(t, s.quic.Stop())
	assert.NoError(t, s.ice.Stop())
}

// connectQUICPair connects two stacks over ICE and starts QUIC on both.
// It returns the QUIC start errors of a and b.
func connectQUICPair(t *testing.T, stackA, stackB *testQUICORTCStack, paramsB QUICParameters) (error, error) {
	t.Helper()

	sigA, sigB := stackA.signal(t), stackB.signal(t)
	if paramsB.Fingerprints == nil {
		paramsB = sigB.quic
	}

	iceErrs := make(chan error, 2)
	go func() { iceErrs <- stackA.startICE(sigB, ICERoleControlling) }()
	go func() { iceErrs <- stackB.startICE(sigA, ICERoleControlled) }()
	require.NoError(t, <-iceErrs)
	require.NoError(t, <-iceErrs)

	errA := make(chan error, 1)
	go func() { errA <- stackA.quic.Start(paramsB) }()
	errB := stackB.quic.Start(sigA.quic)

	return <-errA, errB
}

func TestQUICTransportMedia(t *testing.T) {
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	stack := newTestQUICStack()
	stackA, stackB, closePair := newTestQUICORTCPair(t, stack, stack)

	var statesA []QUICTransportState
	var statesMu sync.Mutex
	stackA.quic.OnStateChange(func(state QUICTransportState) {
		statesMu.Lock()
		statesA = append(statesA, state)
		statesMu.Unlock()
	})

	// The receiving flow is opened before the connection, the sending flow after it.
	flowB, err := stackB.quic.Flow(7)
	require.NoError(t, err)

	errA, errB := connectQUICPair(t, stackA, stackB, QUICParameters{})
	require.NoError(t, errA)
	require.NoError(t, errB)
	require.Equal(t, QUICTransportStateConnected, stackA.quic.State())
	require.Equal(t, QUICTransportStateConnected, stackB.quic.State())

	certA := stackA.quic.certificates[0].x509Cert.Raw
	require.Equal(t, certA, stackB.quic.GetRemoteCertificate())

	flowA, err := stackA.quic.Flow(7)
	require.NoError(t, err)

	track, err := NewTrackLocalStaticSample(RTPCodecCapability{MimeType: MimeTypeVP8}, "video", "pion")
	require.NoError(t, err)
	rtpSender, err := stackA.api.NewRTPSenderWithRoQFlow(track, flowA)
	require.NoError(t, err)
	require.NoError(t, rtpSender.Send(rtpSender.GetParameters()))

	rtpReceiver, err := stackB.api.NewRTPReceiverWithRoQFlow(RTPCodecTypeVideo, flowB)
	require.NoError(t, err)
	require.NoError(t, rtpReceiver.Receive(RTPReceiveParameters{Encodings: []RTPDecodingParameters{{
		RTPCodingParameters: rtpSender.GetParameters().Encodings[0].RTPCodingParameters,
	}}}))

	seenPacket, seenPacketCancel := context.WithCancel(context.Background())
	go func() {
		_, _, readErr := rtpReceiver.Track().ReadRTP()
		assert.NoError(t, readErr)
		seenPacketCancel()
	}()

	ssrc := uint32(rtpSender.GetParameters().Encodings[0].SSRC)

	// RTCP from the receiver side reaches the sender.
	seenRTCP, seenRTCPCancel := context.WithCancel(context.Background())
	go func() {
		pkts, _, readErr := rtpSender.ReadRTCP()
		if readErr == nil {
			for _, pkt := range pkts {
				if pli, ok := pkt.(*rtcp.PictureLossIndication); ok && pli.MediaSSRC == ssrc {
					seenRTCPCancel()
				}
			}
		}
	}()

	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for seenPacket.Err() == nil || seenRTCP.Err() == nil {
		<-ticker.C
		require.NoError(t, track.WriteSample(media.Sample{Data: []byte{0xAA}, Duration: time.Second}))
		_, err = rtpReceiver.RoQFlow().transport.WriteRTCP([]rtcp.Packet{&rtcp.PictureLossIndication{MediaSSRC: ssrc}})
		require.NoError(t, err)
	}

	require.NoError(t, rtpSender.Stop())
	require.NoError(t, rtpReceiver.Stop())
	closePair()

	statesMu.Lock()
	defer statesMu.Unlock()
	require.Equal(t, []QUICTransportState{
		QUICTransportStateConnecting, QUICTransportStateConnected, QUICTransportStateClosed,
	}, statesA)
}

func TestRoQFlowAPI(t *testing.T) {
	stack := newTestQUICStack()
	stackA, _, closePair := newTestQUICORTCPair(t, stack, stack)
	defer closePair()

	flow, err := stackA.quic.Flow(3)
	require.NoError(t, err)
	again, err := stackA.quic.Flow(3)
	require.NoError(t, err)
	assert.Same(t, flow, again)
	assert.Equal(t, uint64(3), flow.ID())
	assert.Same(t, stackA.quic, flow.Transport())
	assert.Equal(t, outboundMTU, flow.MaxRTPPacketSize())

	_, err = stackA.quic.Flow(roq.MaxVarint + 1)
	assert.ErrorIs(t, err, roq.ErrVarintTooLarge)

	track, err := NewTrackLocalStaticSample(RTPCodecCapability{MimeType: MimeTypeVP8}, "video", "pion")
	require.NoError(t, err)

	_, err = stackA.api.NewRTPSenderWithRoQFlow(nil, flow)
	assert.ErrorIs(t, err, errRTPSenderTrackNil)
	_, err = stackA.api.NewRTPSenderWithRoQFlow(track, nil)
	assert.ErrorIs(t, err, errRTPSenderRoQFlowNil)
	_, err = stackA.api.NewRTPReceiverWithRoQFlow(RTPCodecTypeVideo, nil)
	assert.ErrorIs(t, err, errRTPReceiverRoQFlowNil)

	sender, err := stackA.api.NewRTPSenderWithRoQFlow(track, flow)
	require.NoError(t, err)
	assert.Same(t, flow, sender.RoQFlow())
	assert.Nil(t, sender.Transport())

	receiver, err := stackA.api.NewRTPReceiverWithRoQFlow(RTPCodecTypeVideo, flow)
	require.NoError(t, err)
	assert.Same(t, flow, receiver.RoQFlow())
	assert.Nil(t, receiver.Transport())

	require.NoError(t, stackA.quic.Stop())
	_, err = stackA.quic.Flow(4)
	assert.ErrorIs(t, err, errQUICTransportClosed)
}

func TestQUICTransportUndeclaredSSRC(t *testing.T) {
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	stack := newTestQUICStack()
	stackA, stackB, closePair := newTestQUICORTCPair(t, stack, stack)
	errA, errB := connectQUICPair(t, stackA, stackB, QUICParameters{})
	require.NoError(t, errA)
	require.NoError(t, errB)

	flowA, err := stackA.quic.flowTransport(0)
	require.NoError(t, err)
	flowB, err := stackB.quic.flowTransport(0)
	require.NoError(t, err)
	<-flowA.ready()

	writer, err := flowA.openRTPWriteStream()
	require.NoError(t, err)

	accepted := make(chan SSRC)
	go func() {
		rtpStream, rtcpStream, ssrc, acceptErr := flowB.acceptRTPStream()
		if !assert.NoError(t, acceptErr) {
			return
		}
		buf := make([]byte, 1500)
		n, peekErr := rtpStream.Peek(buf)
		assert.NoError(t, peekErr)
		peeked := append([]byte(nil), buf[:n]...)
		n, readErr := rtpStream.Read(buf)
		assert.NoError(t, readErr)
		assert.Equal(t, peeked, buf[:n])
		assert.True(t, flowB.storeSimulcastStream(rtpStream, rtcpStream))
		accepted <- ssrc
	}()

	header := &rtp.Header{Version: 2, SSRC: 0x1234, PayloadType: 96}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		_, err = writer.WriteRTP(header, []byte{1, 2, 3})
		require.NoError(t, err)
		select {
		case ssrc := <-accepted:
			require.Equal(t, SSRC(0x1234), ssrc)
			closePair()

			_, _, _, err = flowB.acceptRTPStream()
			require.ErrorIs(t, err, io.EOF)

			return
		case <-ticker.C:
		}
	}
}

func TestQUICTransportFingerprintMismatch(t *testing.T) {
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	stack := newTestQUICStack()
	stackA, stackB, closePair := newTestQUICORTCPair(t, stack, stack)
	_, otherFingerprints := newQUICTLSTestCertificate(t)

	errA, errB := connectQUICPair(t, stackA, stackB, QUICParameters{Fingerprints: otherFingerprints})
	require.ErrorIs(t, errA, errNoMatchingCertificateFingerprint)
	require.Error(t, errB)
	require.Equal(t, QUICTransportStateFailed, stackA.quic.State())
	require.Equal(t, QUICTransportStateFailed, stackB.quic.State())

	_, err := stackA.quic.flowTransport(0)
	require.ErrorIs(t, err, errQUICTransportClosed)

	closePair()
}

func TestQUICTransportRequiresDatagrams(t *testing.T) {
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	stack := newTestQUICStack()
	stack.noDatagrams = true
	stackA, stackB, closePair := newTestQUICORTCPair(t, stack, stack)

	errA, errB := connectQUICPair(t, stackA, stackB, QUICParameters{})
	require.ErrorIs(t, errA, errQUICNoDatagrams)
	require.ErrorIs(t, errB, errQUICNoDatagrams)

	closePair()
}

func TestQUICTransportRemoteClose(t *testing.T) {
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	stack := newTestQUICStack()
	stackA, stackB, closePair := newTestQUICORTCPair(t, stack, stack)
	errA, errB := connectQUICPair(t, stackA, stackB, QUICParameters{})
	require.NoError(t, errA)
	require.NoError(t, errB)

	flowB, err := stackB.quic.flowTransport(0)
	require.NoError(t, err)
	rtcpStream, err := flowB.openRTCPReadStream(1)
	require.NoError(t, err)

	closed := make(chan struct{})
	stackB.quic.OnStateChange(func(state QUICTransportState) {
		if state == QUICTransportStateClosed {
			close(closed)
		}
	})

	require.NoError(t, stackA.quic.Stop())
	<-closed

	_, err = rtcpStream.Read(make([]byte, 1500))
	require.ErrorIs(t, err, io.EOF)
	_, err = flowB.WriteRTCP([]rtcp.Packet{&rtcp.PictureLossIndication{}})
	require.ErrorIs(t, err, roq.ErrFlowClosed)

	closePair()
}

func TestQUICTransportStopDuringHandshake(t *testing.T) {
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	stackA, stackB, closePair := newTestQUICORTCPair(t, newTestQUICStack(), newTestQUICStack())
	sigA, sigB := stackA.signal(t), stackB.signal(t)

	iceErrs := make(chan error, 2)
	go func() { iceErrs <- stackA.startICE(sigB, ICERoleControlling) }()
	go func() { iceErrs <- stackB.startICE(sigA, ICERoleControlled) }()
	require.NoError(t, <-iceErrs)
	require.NoError(t, <-iceErrs)

	// Stack A runs the server side and waits forever, since B never starts.
	startErr := make(chan error, 1)
	go func() { startErr <- stackA.quic.Start(sigB.quic) }()
	require.Eventually(t, func() bool {
		return stackA.quic.State() == QUICTransportStateConnecting
	}, 5*time.Second, 10*time.Millisecond)

	require.NoError(t, stackA.quic.Stop())
	require.ErrorIs(t, <-startErr, context.Canceled)
	require.Equal(t, QUICTransportStateClosed, stackA.quic.State())

	require.ErrorIs(t, stackA.quic.Start(sigB.quic), errQUICInvalidStart)

	closePair()
}

func TestQUICTransportDatagramTooLarge(t *testing.T) {
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	stack := newTestQUICStack()
	stack.maxDatagramSize = 1000
	stackA, stackB, closePair := newTestQUICORTCPair(t, stack, stack)
	errA, errB := connectQUICPair(t, stackA, stackB, QUICParameters{})
	require.NoError(t, errA)
	require.NoError(t, errB)

	flowA, err := stackA.quic.flowTransport(64)
	require.NoError(t, err)
	require.Equal(t, outboundMTU, flowA.maxRTPPacketSize())

	writer, err := flowA.openRTPWriteStream()
	require.NoError(t, err)
	_, err = writer.WriteRTP(&rtp.Header{Version: 2}, make([]byte, 1100))
	var tooLarge *QUICDatagramTooLargeError
	require.ErrorAs(t, err, &tooLarge)

	// Flow ID 64 takes two bytes as a varint.
	require.Equal(t, 998, flowA.maxRTPPacketSize())

	closePair()
}

func TestQUICTransportStartWithoutStack(t *testing.T) {
	api := NewAPI()
	gatherer, err := api.NewICEGatherer(ICEGatherOptions{})
	require.NoError(t, err)
	quic, err := api.NewQUICTransport(api.NewICETransport(gatherer), nil)
	require.NoError(t, err)

	require.ErrorIs(t, quic.Start(QUICParameters{}), errQUICStackNotSet)
	require.Equal(t, QUICTransportStateNew, quic.State())
	require.NoError(t, quic.Stop())
	require.NoError(t, gatherer.Close())
}
