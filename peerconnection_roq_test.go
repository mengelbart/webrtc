// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"context"
	"testing"
	"time"

	"github.com/pion/rtcp"
	"github.com/pion/rtp/codecs"
	"github.com/pion/transport/v5/test"
	"github.com/pion/webrtc/v4/pkg/media"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newRoQPeerConnectionPair(t *testing.T, stack QUICStack) (*PeerConnection, *PeerConnection) {
	t.Helper()

	newPC := func() *PeerConnection {
		settingEngine := SettingEngine{}
		settingEngine.EnableRTPOverQUIC(true)
		settingEngine.SetQUICStack(stack)
		pc, err := NewAPI(WithSettingEngine(settingEngine)).NewPeerConnection(Configuration{})
		require.NoError(t, err)

		return pc
	}

	return newPC(), newPC()
}

// sendUntil writes samples to track until done is closed.
func sendUntil(t *testing.T, track *TrackLocalStaticSample, done <-chan struct{}) {
	t.Helper()

	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			require.NoError(t, track.WriteSample(media.Sample{Data: []byte{0xAA}, Duration: time.Second}))
		}
	}
}

func TestPeerConnectionRoQMedia(t *testing.T) {
	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	pcOffer, pcAnswer := newRoQPeerConnectionPair(t, newTestQUICStack())

	track, err := NewTrackLocalStaticSample(RTPCodecCapability{MimeType: MimeTypeVP8}, "video", "pion")
	require.NoError(t, err)
	sender, err := pcOffer.AddTrack(track)
	require.NoError(t, err)

	trackReceived := make(chan *RTPReceiver, 1)
	pcAnswer.OnTrack(func(remote *TrackRemote, receiver *RTPReceiver) {
		_, _, readErr := remote.ReadRTP()
		assert.NoError(t, readErr)
		trackReceived <- receiver
	})

	connected := untilConnectionState(PeerConnectionStateConnected, pcOffer, pcAnswer)
	require.NoError(t, signalPairWithOptions(pcOffer, pcAnswer, withDisableInitialDataChannel(true)))
	<-connected

	done := make(chan struct{})
	go func() {
		receiver := <-trackReceived
		assert.NotNil(t, receiver.RoQFlow())
		assert.Nil(t, receiver.Transport())
		close(done)
	}()
	sendUntil(t, track, done)

	require.NotNil(t, sender.RoQFlow())
	assert.Nil(t, sender.Transport())
	assert.Equal(t, QUICTransportStateConnected, pcOffer.quicTransport.State())
	assert.Equal(t, QUICTransportStateConnected, pcAnswer.quicTransport.State())
	// Without data channels DTLS does not start.
	assert.Equal(t, DTLSTransportStateNew, pcOffer.dtlsTransport.State())
	assert.Equal(t, DTLSTransportStateNew, pcAnswer.dtlsTransport.State())

	closePairNow(t, pcOffer, pcAnswer)
}

func TestPeerConnectionRoQWithDataChannel(t *testing.T) {
	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	pcOffer, pcAnswer := newRoQPeerConnectionPair(t, newTestQUICStack())

	track, err := NewTrackLocalStaticSample(RTPCodecCapability{MimeType: MimeTypeVP8}, "video", "pion")
	require.NoError(t, err)
	_, err = pcOffer.AddTrack(track)
	require.NoError(t, err)

	trackReceived := make(chan struct{})
	pcAnswer.OnTrack(func(remote *TrackRemote, _ *RTPReceiver) {
		_, _, readErr := remote.ReadRTP()
		assert.NoError(t, readErr)
		close(trackReceived)
	})

	dataChannelOpen := make(chan struct{})
	pcAnswer.OnDataChannel(func(d *DataChannel) {
		d.OnOpen(func() { close(dataChannelOpen) })
	})

	connected := untilConnectionState(PeerConnectionStateConnected, pcOffer, pcAnswer)
	require.NoError(t, signalPair(pcOffer, pcAnswer))
	<-connected
	<-dataChannelOpen
	sendUntil(t, track, trackReceived)

	assert.Equal(t, QUICTransportStateConnected, pcOffer.quicTransport.State())
	assert.Equal(t, DTLSTransportStateConnected, pcOffer.dtlsTransport.State())

	closePairNow(t, pcOffer, pcAnswer)
}

func TestPeerConnectionRoQRTCP(t *testing.T) {
	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	pcOffer, pcAnswer := newRoQPeerConnectionPair(t, newTestQUICStack())

	track, err := NewTrackLocalStaticSample(RTPCodecCapability{MimeType: MimeTypeVP8}, "video", "pion")
	require.NoError(t, err)
	sender, err := pcOffer.AddTrack(track)
	require.NoError(t, err)

	pcAnswer.OnTrack(func(remote *TrackRemote, _ *RTPReceiver) {
		for {
			if _, _, readErr := remote.ReadRTP(); readErr != nil {
				return
			}
		}
	})

	connected := untilConnectionState(PeerConnectionStateConnected, pcOffer, pcAnswer)
	require.NoError(t, signalPairWithOptions(pcOffer, pcAnswer, withDisableInitialDataChannel(true)))
	<-connected

	ssrc := uint32(sender.GetParameters().Encodings[0].SSRC)
	pliReceived := make(chan struct{})
	go func() {
		waitForPLI(sender, ssrc)
		close(pliReceived)
	}()

	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for waiting := true; waiting; {
		select {
		case <-pliReceived:
			waiting = false
		case <-ticker.C:
			require.NoError(t, track.WriteSample(media.Sample{Data: []byte{0xAA}, Duration: time.Second}))
			require.NoError(t, pcAnswer.WriteRTCP([]rtcp.Packet{&rtcp.PictureLossIndication{MediaSSRC: ssrc}}))
		}
	}

	closePairNow(t, pcOffer, pcAnswer)
}

// waitForPLI returns once sender reads a PLI for ssrc or its RTCP stream ends.
func waitForPLI(sender *RTPSender, ssrc uint32) {
	for {
		pkts, _, err := sender.ReadRTCP()
		if err != nil {
			return
		}
		for _, pkt := range pkts {
			if pli, ok := pkt.(*rtcp.PictureLossIndication); ok && pli.MediaSSRC == ssrc {
				return
			}
		}
	}
}

func TestPeerConnectionRoQRTCPPerFlow(t *testing.T) {
	pc := newRoQPeerConnection(t, true)
	defer func() { assert.NoError(t, pc.Close()) }()

	track, err := NewTrackLocalStaticSample(RTPCodecCapability{MimeType: MimeTypeVP8}, "video", "pion")
	require.NoError(t, err)
	sender, err := pc.AddTrack(track)
	require.NoError(t, err)
	transceiver := pc.GetTransceivers()[0]
	require.NoError(t, transceiver.SetMid("0"))

	pc.setRTPTransport(&rtpTransportNegotiation{
		kind:         rtpTransportKindRoQ,
		flowIDs:      map[string]uint64{"0": 4},
		bundleFlowID: 2,
	})
	require.NoError(t, pc.bindSenderTransport(transceiver, sender))
	sender.trackEncodings[0].ssrc = 1234

	transport, err := pc.rtcpTransport(&rtcp.PictureLossIndication{MediaSSRC: 1234})
	require.NoError(t, err)
	assert.Equal(t, uint64(4), transport.(*roqFlowTransport).id) //nolint:forcetypeassert

	transport, err = pc.rtcpTransport(&rtcp.PictureLossIndication{MediaSSRC: 99})
	require.NoError(t, err)
	assert.Equal(t, uint64(2), transport.(*roqFlowTransport).id) //nolint:forcetypeassert
}

func TestPeerConnectionRoQRemoteClose(t *testing.T) {
	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	pcOffer, pcAnswer := newRoQPeerConnectionPair(t, newTestQUICStack())
	_, err := pcOffer.AddTransceiverFromKind(RTPCodecTypeVideo)
	require.NoError(t, err)

	connected := untilConnectionState(PeerConnectionStateConnected, pcOffer, pcAnswer)
	require.NoError(t, signalPairWithOptions(pcOffer, pcAnswer, withDisableInitialDataChannel(true)))
	<-connected

	closed := untilConnectionState(PeerConnectionStateClosed, pcAnswer)
	require.NoError(t, pcOffer.Close())
	<-closed
	assert.Equal(t, QUICTransportStateClosed, pcAnswer.quicTransport.State())
}

func TestPeerConnectionRoQPacketSize(t *testing.T) {
	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	stack := newTestQUICStack()
	stack.maxDatagramSize = 600
	pcOffer, pcAnswer := newRoQPeerConnectionPair(t, stack)

	track, err := NewTrackLocalStaticSample(RTPCodecCapability{MimeType: MimeTypeVP8}, "video", "pion")
	require.NoError(t, err)
	sender, err := pcOffer.AddTrack(track)
	require.NoError(t, err)

	pcAnswer.OnTrack(func(remote *TrackRemote, _ *RTPReceiver) {
		for {
			if _, _, readErr := remote.ReadRTP(); readErr != nil {
				return
			}
		}
	})

	connected := untilConnectionState(PeerConnectionStateConnected, pcOffer, pcAnswer)
	require.NoError(t, signalPairWithOptions(pcOffer, pcAnswer, withDisableInitialDataChannel(true)))
	<-connected

	// The first sample exceeds the DATAGRAM limit and lowers it, later samples fit.
	flow := sender.RoQFlow()
	require.NotNil(t, flow)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for flow.MaxRTPPacketSize() == outboundMTU && ctx.Err() == nil {
		// Writes fail until the limit is lowered.
		_ = track.WriteSample(media.Sample{Data: make([]byte, 2000), Duration: time.Second})
		time.Sleep(20 * time.Millisecond)
	}
	maxSize := flow.MaxRTPPacketSize()
	assert.Less(t, maxSize, 600)

	packets := track.packetizer.Packetize(make([]byte, 2000), 1)
	require.NotEmpty(t, packets)
	for _, pkt := range packets {
		assert.LessOrEqual(t, pkt.MarshalSize(), maxSize)
	}

	closePairNow(t, pcOffer, pcAnswer)
}

func TestSizeLimitedPayloader(t *testing.T) {
	limit := 0
	payloader := &sizeLimitedPayloader{
		Payloader:        &codecs.VP8Payloader{},
		maxRTPPacketSize: func() int { return limit },
	}

	payloads := payloader.Payload(outboundMTU-rtpHeaderSize, make([]byte, 2000))
	assert.Len(t, payloads, 2)

	limit = 500
	for _, payload := range payloader.Payload(outboundMTU-rtpHeaderSize, make([]byte, 2000)) {
		assert.LessOrEqual(t, len(payload), limit-rtpHeaderSize)
	}
}

func TestAggregateTransportStates(t *testing.T) {
	for _, tc := range []struct {
		states []DTLSTransportState
		want   DTLSTransportState
	}{
		{nil, DTLSTransportStateNew},
		{[]DTLSTransportState{DTLSTransportStateNew}, DTLSTransportStateNew},
		{[]DTLSTransportState{DTLSTransportStateClosed}, DTLSTransportStateClosed},
		{[]DTLSTransportState{DTLSTransportStateNew, DTLSTransportStateClosed}, DTLSTransportStateNew},
		{[]DTLSTransportState{DTLSTransportStateNew, DTLSTransportStateConnected}, DTLSTransportStateConnecting},
		{[]DTLSTransportState{DTLSTransportStateConnecting, DTLSTransportStateConnected}, DTLSTransportStateConnecting},
		{[]DTLSTransportState{DTLSTransportStateClosed, DTLSTransportStateConnected}, DTLSTransportStateConnected},
		{[]DTLSTransportState{DTLSTransportStateConnected, DTLSTransportStateConnected}, DTLSTransportStateConnected},
		{[]DTLSTransportState{DTLSTransportStateConnected, DTLSTransportStateFailed}, DTLSTransportStateFailed},
	} {
		assert.Equal(t, tc.want, aggregateTransportStates(tc.states...), "%v", tc.states)
	}
}
