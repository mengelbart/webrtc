// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package quicgo

import (
	"bytes"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/interceptor"
	"github.com/pion/interceptor/pkg/twcc"
	"github.com/pion/rtp"
	"github.com/pion/transport/v5/test"
	"github.com/pion/transport/v5/vnet"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newRoQPeerConnectionWithTWCC is newRoQPeerConnection with the default interceptors and
// transport-wide sequence numbers on outgoing packets.
func newRoQPeerConnectionWithTWCC(t *testing.T, network *vnet.Net) *webrtc.PeerConnection {
	t.Helper()

	settingEngine := webrtc.SettingEngine{}
	settingEngine.SetNet(network)
	settingEngine.SetQUICStack(&Stack{})
	settingEngine.EnableRTPOverQUIC(true)
	mediaEngine := &webrtc.MediaEngine{}
	require.NoError(t, mediaEngine.RegisterDefaultCodecs())
	registry := &interceptor.Registry{}
	require.NoError(t, webrtc.RegisterDefaultInterceptors(mediaEngine, registry))
	twccHeader, err := twcc.NewHeaderExtensionInterceptor()
	require.NoError(t, err)
	registry.Add(twccHeader)
	pc, err := webrtc.NewAPI(
		webrtc.WithSettingEngine(settingEngine), webrtc.WithMediaEngine(mediaEngine), webrtc.WithInterceptorRegistry(registry),
	).NewPeerConnection(webrtc.Configuration{})
	require.NoError(t, err)

	return pc
}

// TestPeerConnectionRoQFullSizeWithHeaderExtensions checks that full-size packets and their RTX
// retransmissions still fit into DATAGRAMs after interceptors added header extensions.
func TestPeerConnectionRoQFullSizeWithHeaderExtensions(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	netA, netB, wan := newVNetPair(t)
	pcOffer, pcAnswer := newRoQPeerConnectionWithTWCC(t, netA), newRoQPeerConnectionWithTWCC(t, netB)

	track, err := webrtc.NewTrackLocalStaticSample(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8}, "video", "pion")
	require.NoError(t, err)
	sender, err := pcOffer.AddTrack(track)
	require.NoError(t, err)
	go drainRTCP(sender)

	var (
		mu                  sync.Mutex
		maxSize, maxRTXSize int
		hasExtension        bool
	)
	pcAnswer.OnTrack(func(remote *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		buf := make([]byte, 1500)
		for {
			n, attributes, readErr := remote.Read(buf)
			if readErr != nil {
				return
			}
			pkt := &rtp.Packet{}
			if !assert.NoError(t, pkt.Unmarshal(buf[:n])) {
				return
			}
			mu.Lock()
			if attributes.Get(webrtc.AttributeRtxSsrc) != nil {
				maxRTXSize = max(maxRTXSize, n)
			} else {
				maxSize = max(maxSize, n)
			}
			hasExtension = hasExtension || len(pkt.Extensions) > 0
			mu.Unlock()
		}
	})

	connectRoQPair(t, pcOffer, pcAnswer)
	fullSize := sender.RoQFlow().MaxRTPPacketSize()

	// Dropping every fifth packet makes NACK and RTX retransmit full-size packets.
	var chunks atomic.Uint32
	wan.AddChunkFilter(func(c vnet.Chunk) bool {
		if addr, ok := c.SourceAddr().(*net.UDPAddr); !ok || !addr.IP.Equal(net.ParseIP("1.2.3.4")) {
			return true
		}

		return chunks.Add(1)%5 != 0
	})

	// Frames span several full-size RTP packets.
	const frames, frameSize = 50, 4000
	for range frames {
		require.NoError(t, track.WriteSample(media.Sample{Data: bytes.Repeat([]byte{0xAA}, frameSize), Duration: time.Second}))
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)

	mu.Lock()
	assert.True(t, hasExtension)
	assert.Greater(t, maxSize, fullSize)
	assert.Equal(t, maxSize, maxRTXSize)
	mu.Unlock()

	closeRoQPair(t, wan, pcOffer, pcAnswer)
}
