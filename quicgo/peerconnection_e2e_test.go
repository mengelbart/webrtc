// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package quicgo

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/sdp/v3"
	"github.com/pion/transport/v5/test"
	"github.com/pion/transport/v5/vnet"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// connectRoQPair signals pcOffer and pcAnswer and waits until both are connected.
func connectRoQPair(t *testing.T, pcOffer, pcAnswer *webrtc.PeerConnection) {
	t.Helper()

	connected := untilState(webrtc.PeerConnectionStateConnected, pcOffer, pcAnswer)
	signalRoQPair(t, pcOffer, pcAnswer)
	<-connected
}

func closeRoQPair(t *testing.T, wan *vnet.Router, pcs ...*webrtc.PeerConnection) {
	t.Helper()

	for _, pc := range pcs {
		assert.NoError(t, pc.Close())
	}
	assert.NoError(t, wan.Stop())
}

// writeSamplesUntil writes a sample to each track every 20ms until done is closed.
func writeSamplesUntil(t *testing.T, done <-chan struct{}, tracks ...*webrtc.TrackLocalStaticSample) {
	t.Helper()

	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			for _, track := range tracks {
				require.NoError(t, track.WriteSample(media.Sample{Data: []byte{0xAA}, Duration: time.Second}))
			}
		}
	}
}

// drainRTCP reads RTCP from sender until it is stopped, which runs the sender's interceptors.
func drainRTCP(sender *webrtc.RTPSender) {
	buf := make([]byte, 1500)
	for {
		if _, _, err := sender.Read(buf); err != nil {
			return
		}
	}
}

func headerExtensionID(t *testing.T, params webrtc.RTPSendParameters, uri string) uint8 {
	t.Helper()

	for _, extension := range params.HeaderExtensions {
		if extension.URI == uri {
			return uint8(extension.ID) //nolint:gosec
		}
	}
	require.Failf(t, "header extension not negotiated", "%s", uri)

	return 0
}

func TestPeerConnectionRoQSimulcast(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	netA, netB, wan := newVNetPair(t)
	pcOffer, pcAnswer := newRoQPeerConnection(t, netA), newRoQPeerConnection(t, netB)

	rids := []string{"a", "b", "c"}
	tracks := make([]*webrtc.TrackLocalStaticRTP, len(rids))
	for i, rid := range rids {
		track, err := webrtc.NewTrackLocalStaticRTP(
			webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8}, "video", "pion", webrtc.WithRTPStreamID(rid),
		)
		require.NoError(t, err)
		tracks[i] = track
	}
	sender, err := pcOffer.AddTrack(tracks[0])
	require.NoError(t, err)
	require.NoError(t, sender.AddEncoding(tracks[1]))
	require.NoError(t, sender.AddEncoding(tracks[2]))
	go drainRTCP(sender)

	var ridsMu sync.Mutex
	ridsReceived := map[string]int{}
	allReceived := make(chan struct{})
	pcAnswer.OnTrack(func(remote *webrtc.TrackRemote, receiver *webrtc.RTPReceiver) {
		assert.NotNil(t, receiver.RoQFlow())
		_, _, readErr := remote.ReadRTP()
		assert.NoError(t, readErr)

		ridsMu.Lock()
		defer ridsMu.Unlock()
		ridsReceived[remote.RID()]++
		if len(ridsReceived) == len(rids) {
			close(allReceived)
		}
	})

	connectRoQPair(t, pcOffer, pcAnswer)

	params := sender.GetParameters()
	midID := headerExtensionID(t, params, sdp.SDESMidURI)
	ridID := headerExtensionID(t, params, sdp.SDESRTPStreamIDURI)
	payloadType := uint8(params.Codecs[0].PayloadType)

	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for sequenceNumber := uint16(0); ; sequenceNumber++ {
		select {
		case <-allReceived:
			ridsMu.Lock()
			for _, rid := range rids {
				assert.Equal(t, 1, ridsReceived[rid], rid)
			}
			ridsMu.Unlock()
			closeRoQPair(t, wan, pcOffer, pcAnswer)

			return
		case <-ticker.C:
		}
		for _, track := range tracks {
			pkt := &rtp.Packet{
				Header:  rtp.Header{Version: 2, SequenceNumber: sequenceNumber, PayloadType: payloadType},
				Payload: []byte{0x00},
			}
			require.NoError(t, pkt.Header.SetExtension(midID, []byte("0")))
			require.NoError(t, pkt.Header.SetExtension(ridID, []byte(track.RID())))
			require.NoError(t, track.WriteRTP(pkt))
		}
	}
}

func TestPeerConnectionRoQRTX(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	netA, netB, wan := newVNetPair(t)
	pcOffer, pcAnswer := newRoQPeerConnection(t, netA), newRoQPeerConnection(t, netB)

	track, err := webrtc.NewTrackLocalStaticSample(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8}, "video", "pion")
	require.NoError(t, err)
	sender, err := pcOffer.AddTrack(track)
	require.NoError(t, err)
	go drainRTCP(sender)

	rtxReceived := make(chan struct{})
	pcAnswer.OnTrack(func(remote *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		encoding := sender.GetParameters().Encodings[0]
		for {
			pkt, attributes, readErr := remote.ReadRTP()
			if readErr != nil {
				return
			}
			assert.Equal(t, uint32(encoding.SSRC), pkt.SSRC)
			if rtxSSRC := attributes.Get(webrtc.AttributeRtxSsrc); rtxSSRC != nil {
				assert.Equal(t, uint32(encoding.RTX.SSRC), rtxSSRC)
				close(rtxReceived)

				return
			}
		}
	})

	connectRoQPair(t, pcOffer, pcAnswer)

	// QUIC does not retransmit DATAGRAMs, so lost RTP packets are only recovered by NACK and RTX.
	var chunks atomic.Uint32
	wan.AddChunkFilter(func(c vnet.Chunk) bool {
		if addr, ok := c.SourceAddr().(*net.UDPAddr); !ok || !addr.IP.Equal(net.ParseIP("1.2.3.4")) {
			return true
		}

		return chunks.Add(1)%5 != 0
	})

	writeSamplesUntil(t, rtxReceived, track)
	closeRoQPair(t, wan, pcOffer, pcAnswer)
}

func TestPeerConnectionRoQRenegotiation(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	netA, netB, wan := newVNetPair(t)
	pcOffer, pcAnswer := newRoQPeerConnection(t, netA), newRoQPeerConnection(t, netB)

	newTrack := func(id string) *webrtc.TrackLocalStaticSample {
		track, err := webrtc.NewTrackLocalStaticSample(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8}, id, "pion")
		require.NoError(t, err)

		return track
	}
	trackA, trackB := newTrack("a"), newTrack("b")
	_, err := pcOffer.AddTrack(trackA)
	require.NoError(t, err)

	var receivedMu sync.Mutex
	received := map[string]chan struct{}{"a": make(chan struct{}), "b": make(chan struct{})}
	pcAnswer.OnTrack(func(remote *webrtc.TrackRemote, receiver *webrtc.RTPReceiver) {
		assert.NotNil(t, receiver.RoQFlow())
		_, _, readErr := remote.ReadRTP()
		assert.NoError(t, readErr)

		receivedMu.Lock()
		defer receivedMu.Unlock()
		close(received[remote.ID()])
	})

	connectRoQPair(t, pcOffer, pcAnswer)
	writeSamplesUntil(t, received["a"], trackA)

	t.Run("AddTrack", func(t *testing.T) {
		senderB, err := pcOffer.AddTrack(trackB)
		require.NoError(t, err)
		signalRoQPair(t, pcOffer, pcAnswer)
		require.NotNil(t, senderB.RoQFlow())
		writeSamplesUntil(t, received["b"], trackA, trackB)
	})

	t.Run("AddDataChannel", func(t *testing.T) {
		opened := make(chan struct{})
		pcAnswer.OnDataChannel(func(d *webrtc.DataChannel) {
			d.OnOpen(func() { close(opened) })
		})
		_, err := pcOffer.CreateDataChannel("data", nil)
		require.NoError(t, err)
		signalRoQPair(t, pcOffer, pcAnswer)
		<-opened
		assert.Equal(t, webrtc.PeerConnectionStateConnected, pcOffer.ConnectionState())
		assert.Equal(t, webrtc.PeerConnectionStateConnected, pcAnswer.ConnectionState())
	})

	closeRoQPair(t, wan, pcOffer, pcAnswer)
}

func TestPeerConnectionRoQAudioVideoBidirectional(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	netA, netB, wan := newVNetPair(t)
	pcOffer, pcAnswer := newRoQPeerConnection(t, netA), newRoQPeerConnection(t, netB)

	newTrack := func(pc *webrtc.PeerConnection, mimeType, id string) *webrtc.TrackLocalStaticSample {
		track, err := webrtc.NewTrackLocalStaticSample(webrtc.RTPCodecCapability{MimeType: mimeType}, id, "pion")
		require.NoError(t, err)
		_, err = pc.AddTrack(track)
		require.NoError(t, err)

		return track
	}
	offerAudio := newTrack(pcOffer, webrtc.MimeTypeOpus, "offer-audio")
	offerVideo := newTrack(pcOffer, webrtc.MimeTypeVP8, "offer-video")
	answerAudio := newTrack(pcAnswer, webrtc.MimeTypeOpus, "answer-audio")

	onTracks := func(pc *webrtc.PeerConnection, ids ...string) <-chan struct{} {
		var mu sync.Mutex
		var wg sync.WaitGroup
		wg.Add(len(ids))
		pending := map[string]bool{}
		for _, id := range ids {
			pending[id] = true
		}
		pc.OnTrack(func(remote *webrtc.TrackRemote, receiver *webrtc.RTPReceiver) {
			assert.NotNil(t, receiver.RoQFlow())
			_, _, readErr := remote.ReadRTP()
			assert.NoError(t, readErr)

			mu.Lock()
			defer mu.Unlock()
			assert.True(t, pending[remote.ID()], remote.ID())
			delete(pending, remote.ID())
			wg.Done()
		})
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()

		return done
	}
	answerReceived := onTracks(pcAnswer, "offer-audio", "offer-video")
	offerReceived := onTracks(pcOffer, "answer-audio")

	connectRoQPair(t, pcOffer, pcAnswer)
	allReceived := make(chan struct{})
	go func() {
		<-answerReceived
		<-offerReceived
		close(allReceived)
	}()
	writeSamplesUntil(t, allReceived, offerAudio, offerVideo, answerAudio)

	// Closing the answerer closes the offerer through the QUIC connection.
	closed := untilState(webrtc.PeerConnectionStateClosed, pcOffer)
	require.NoError(t, pcAnswer.Close())
	<-closed
	closeRoQPair(t, wan, pcOffer)
}
