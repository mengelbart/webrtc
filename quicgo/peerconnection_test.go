// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package quicgo

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/pion/rtcp"
	"github.com/pion/transport/v5/test"
	"github.com/pion/transport/v5/vnet"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newRoQPeerConnection(t *testing.T, network *vnet.Net) *webrtc.PeerConnection {
	t.Helper()

	settingEngine := webrtc.SettingEngine{}
	settingEngine.SetNet(network)
	settingEngine.SetQUICStack(&Stack{})
	settingEngine.EnableRTPOverQUIC(true)
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(settingEngine)).NewPeerConnection(webrtc.Configuration{})
	require.NoError(t, err)

	return pc
}

// signalRoQPair runs a full offer/answer exchange with gathering complete before each description is sent.
func signalRoQPair(t *testing.T, pcOffer, pcAnswer *webrtc.PeerConnection) {
	t.Helper()

	offer, err := pcOffer.CreateOffer(nil)
	require.NoError(t, err)
	offerGathered := webrtc.GatheringCompletePromise(pcOffer)
	require.NoError(t, pcOffer.SetLocalDescription(offer))
	<-offerGathered
	require.NoError(t, pcAnswer.SetRemoteDescription(*pcOffer.LocalDescription()))

	answer, err := pcAnswer.CreateAnswer(nil)
	require.NoError(t, err)
	answerGathered := webrtc.GatheringCompletePromise(pcAnswer)
	require.NoError(t, pcAnswer.SetLocalDescription(answer))
	<-answerGathered
	require.NoError(t, pcOffer.SetRemoteDescription(*pcAnswer.LocalDescription()))
}

// untilState returns a channel that is closed once every pc reached state.
func untilState(state webrtc.PeerConnectionState, pcs ...*webrtc.PeerConnection) <-chan struct{} {
	var wg sync.WaitGroup
	wg.Add(len(pcs))
	for _, pc := range pcs {
		var once sync.Once
		pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
			if s == state {
				once.Do(wg.Done)
			}
		})
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	return done
}

// reportPacketSizes reads remote until it fails and sends each new maximum packet size to sizes.
func reportPacketSizes(remote *webrtc.TrackRemote, sizes chan<- int) {
	buf := make([]byte, 1500)
	maxSize := 0
	for {
		n, _, err := remote.Read(buf)
		if err != nil {
			return
		}
		if n > maxSize {
			maxSize = n
			select {
			case sizes <- n:
			default:
			}
		}
	}
}

// waitForPLI returns once sender reads a PLI for ssrc or its RTCP stream ends.
func waitForPLI(sender *webrtc.RTPSender, ssrc uint32) {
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

func TestPeerConnectionRoQ(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	netA, netB, wan := newVNetPair(t)
	pcOffer, pcAnswer := newRoQPeerConnection(t, netA), newRoQPeerConnection(t, netB)

	track, err := webrtc.NewTrackLocalStaticSample(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8}, "video", "pion",
	)
	require.NoError(t, err)
	sender, err := pcOffer.AddTrack(track)
	require.NoError(t, err)

	// Frames span several full-size RTP packets, which must fit into single DATAGRAMs.
	const frameSize = 4000
	packetSizes := make(chan int, 1)
	pcAnswer.OnTrack(func(remote *webrtc.TrackRemote, receiver *webrtc.RTPReceiver) {
		assert.NotNil(t, receiver.RoQFlow())
		reportPacketSizes(remote, packetSizes)
	})

	connected := untilState(webrtc.PeerConnectionStateConnected, pcOffer, pcAnswer)
	signalRoQPair(t, pcOffer, pcAnswer)
	<-connected

	flow := sender.RoQFlow()
	require.NotNil(t, flow)
	assert.Nil(t, sender.Transport())
	fullSize := flow.MaxRTPPacketSize()

	ssrc := uint32(sender.GetParameters().Encodings[0].SSRC)
	pliReceived := make(chan struct{})
	go func() {
		waitForPLI(sender, ssrc)
		close(pliReceived)
	}()

	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	seenFullSize, seenPLI := false, false
	for !seenFullSize || !seenPLI {
		select {
		case n := <-packetSizes:
			require.LessOrEqual(t, n, fullSize)
			seenFullSize = n == fullSize
		case <-pliReceived:
			seenPLI = true
			pliReceived = nil
		case <-ticker.C:
			require.NoError(t, track.WriteSample(media.Sample{Data: bytes.Repeat([]byte{0xAA}, frameSize), Duration: time.Second}))
			require.NoError(t, pcAnswer.WriteRTCP([]rtcp.Packet{&rtcp.PictureLossIndication{MediaSSRC: ssrc}}))
		}
	}

	// Closing one side closes the other through the QUIC connection.
	closed := untilState(webrtc.PeerConnectionStateClosed, pcAnswer)
	require.NoError(t, pcOffer.Close())
	<-closed
	require.NoError(t, pcAnswer.Close())
	require.NoError(t, wan.Stop())
}
