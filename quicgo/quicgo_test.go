// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package quicgo

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/transport/v5/test"
	"github.com/pion/transport/v5/vnet"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	return &tls.Config{
		Certificates:       []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:         []string{"roq-14"},
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS13,
	}
}

func dialPair(t *testing.T) (webrtc.QUICConnection, webrtc.QUICConnection, func()) {
	t.Helper()

	serverConn, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx
	require.NoError(t, err)
	clientConn, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stack := &Stack{}
	conf := webrtc.QUICConfig{EnableDatagrams: true}

	accepted := make(chan webrtc.QUICConnection, 1)
	go func() {
		conn, acceptErr := stack.Accept(ctx, serverConn, newTestTLSConfig(t), conf)
		assert.NoError(t, acceptErr)
		accepted <- conn
	}()
	client, err := stack.Dial(ctx, clientConn, serverConn.LocalAddr(), newTestTLSConfig(t), conf)
	require.NoError(t, err)
	server := <-accepted
	require.NotNil(t, server)

	return client, server, func() {
		assert.NoError(t, client.CloseWithError(0, ""))
		assert.NoError(t, server.CloseWithError(0, ""))
		assert.NoError(t, clientConn.Close())
		assert.NoError(t, serverConn.Close())
	}
}

func TestStack(t *testing.T) {
	lim := test.TimeOut(10 * time.Second)
	defer lim.Stop()

	client, server, closePair := dialPair(t)
	defer closePair()

	require.True(t, client.ConnectionState().SupportsDatagrams)
	require.Equal(t, "roq-14", server.ConnectionState().TLS.NegotiatedProtocol)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("Datagram", func(t *testing.T) {
		require.NoError(t, client.SendDatagram([]byte("hello")))
		b, err := server.ReceiveDatagram(ctx)
		require.NoError(t, err)
		require.Equal(t, []byte("hello"), b)
	})

	t.Run("DatagramTooLarge", func(t *testing.T) {
		err := client.SendDatagram(make([]byte, 2000))
		var tooLarge *webrtc.QUICDatagramTooLargeError
		require.ErrorAs(t, err, &tooLarge)
		require.Positive(t, tooLarge.MaxPayloadSize)
		require.Less(t, tooLarge.MaxPayloadSize, 2000)
		require.NoError(t, client.SendDatagram(make([]byte, tooLarge.MaxPayloadSize)))
	})

	t.Run("UniStream", func(t *testing.T) {
		send, err := client.OpenUniStream(ctx)
		require.NoError(t, err)
		_, err = send.Write([]byte("stream"))
		require.NoError(t, err)
		require.NoError(t, send.Close())

		recv, err := server.AcceptUniStream(ctx)
		require.NoError(t, err)
		b, err := io.ReadAll(recv)
		require.NoError(t, err)
		require.True(t, bytes.Equal([]byte("stream"), b))
	})

	t.Run("Close", func(t *testing.T) {
		require.NoError(t, client.CloseWithError(0x7, "bye"))
		select {
		case <-server.Context().Done():
		case <-ctx.Done():
			require.Fail(t, "peer did not see the close")
		}
	})
}

type ortcStack struct {
	api      *webrtc.API
	gatherer *webrtc.ICEGatherer
	ice      *webrtc.ICETransport
	quic     *webrtc.QUICTransport
}

func newORTCStack(t *testing.T, network *vnet.Net) *ortcStack {
	t.Helper()

	settingEngine := webrtc.SettingEngine{}
	settingEngine.SetNet(network)
	settingEngine.SetQUICStack(&Stack{})
	api := webrtc.NewAPI(webrtc.WithSettingEngine(settingEngine))
	gatherer, err := api.NewICEGatherer(webrtc.ICEGatherOptions{})
	require.NoError(t, err)
	ice := api.NewICETransport(gatherer)
	quic, err := api.NewQUICTransport(ice, nil)
	require.NoError(t, err)

	gathered := make(chan struct{})
	gatherer.OnLocalCandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			close(gathered)
		}
	})
	require.NoError(t, gatherer.Gather())
	<-gathered

	return &ortcStack{api: api, gatherer: gatherer, ice: ice, quic: quic}
}

func (s *ortcStack) start(t *testing.T, remote *ortcStack, role webrtc.ICERole) error {
	t.Helper()

	candidates, err := remote.gatherer.GetLocalCandidates()
	require.NoError(t, err)
	iceParams, err := remote.gatherer.GetLocalParameters()
	require.NoError(t, err)
	quicParams, err := remote.quic.GetLocalParameters()
	require.NoError(t, err)

	require.NoError(t, s.ice.SetRemoteCandidates(candidates))
	if err := s.ice.Start(nil, iceParams, &role); err != nil {
		return err
	}

	return s.quic.Start(quicParams)
}

func newVNetPair(t *testing.T) (*vnet.Net, *vnet.Net, *vnet.Router) {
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

	return netA, netB, wan
}

func connectORTCPair(t *testing.T, stackA, stackB *ortcStack) {
	t.Helper()

	errs := make(chan error, 2)
	go func() { errs <- stackA.start(t, stackB, webrtc.ICERoleControlling) }()
	go func() { errs <- stackB.start(t, stackA, webrtc.ICERoleControlled) }()
	require.NoError(t, <-errs)
	require.NoError(t, <-errs)
}

func TestQUICTransportOverICE(t *testing.T) {
	lim := test.TimeOut(20 * time.Second)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	netA, netB, wan := newVNetPair(t)
	stackA, stackB := newORTCStack(t, netA), newORTCStack(t, netB)
	connectORTCPair(t, stackA, stackB)

	require.Equal(t, webrtc.QUICTransportStateConnected, stackA.quic.State())
	require.Equal(t, webrtc.QUICTransportStateConnected, stackB.quic.State())
	require.NotEmpty(t, stackA.quic.GetRemoteCertificate())

	closed := make(chan struct{})
	stackB.quic.OnStateChange(func(state webrtc.QUICTransportState) {
		if state == webrtc.QUICTransportStateClosed {
			close(closed)
		}
	})
	require.NoError(t, stackA.quic.Stop())
	<-closed

	require.NoError(t, stackB.quic.Stop())
	require.NoError(t, stackA.ice.Stop())
	require.NoError(t, stackB.ice.Stop())
	require.NoError(t, wan.Stop())
}

func TestMediaOverRoQFlow(t *testing.T) {
	lim := test.TimeOut(20 * time.Second)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	netA, netB, wan := newVNetPair(t)
	stackA, stackB := newORTCStack(t, netA), newORTCStack(t, netB)
	connectORTCPair(t, stackA, stackB)

	flowA, err := stackA.quic.Flow(5)
	require.NoError(t, err)
	flowB, err := stackB.quic.Flow(5)
	require.NoError(t, err)

	track, err := webrtc.NewTrackLocalStaticSample(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8}, "video", "pion",
	)
	require.NoError(t, err)
	sender, err := stackA.api.NewRTPSenderWithRoQFlow(track, flowA)
	require.NoError(t, err)
	require.NoError(t, sender.Send(sender.GetParameters()))

	receiver, err := stackB.api.NewRTPReceiverWithRoQFlow(webrtc.RTPCodecTypeVideo, flowB)
	require.NoError(t, err)
	require.NoError(t, receiver.Receive(webrtc.RTPReceiveParameters{Encodings: []webrtc.RTPDecodingParameters{{
		RTPCodingParameters: sender.GetParameters().Encodings[0].RTPCodingParameters,
	}}}))

	// Frames span several full-size RTP packets, which must fit into single DATAGRAMs.
	const frameSize = 4000
	fullSize := flowA.MaxRTPPacketSize()
	seenFullSize := make(chan int, 1)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, _, readErr := receiver.Track().Read(buf)
			if readErr != nil || n == fullSize {
				seenFullSize <- n

				return
			}
		}
	}()

	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for len(seenFullSize) == 0 {
		<-ticker.C
		require.NoError(t, track.WriteSample(media.Sample{Data: bytes.Repeat([]byte{0xAA}, frameSize), Duration: time.Second}))
	}
	require.Equal(t, fullSize, <-seenFullSize)

	require.NoError(t, sender.Stop())
	require.NoError(t, receiver.Stop())
	require.NoError(t, stackA.quic.Stop())
	require.NoError(t, stackB.quic.Stop())
	require.NoError(t, stackA.ice.Stop())
	require.NoError(t, stackB.ice.Stop())
	require.NoError(t, wan.Stop())
}
