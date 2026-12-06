// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"strings"
	"testing"
	"time"

	"github.com/pion/sdp/v3"
	"github.com/pion/transport/v5/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// skipWithoutSDPQUICProto skips tests that need pion/sdp to parse the QUIC proto.
func skipWithoutSDPQUICProto(t *testing.T) {
	t.Helper()

	desc := "v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nm=video 9 QUIC/RTP/AVPF 96\r\n"
	if err := (&sdp.SessionDescription{}).UnmarshalString(desc); err != nil {
		t.Skipf("pion/sdp can not parse the QUIC proto: %v", err)
	}
}

func newRoQPeerConnection(t *testing.T, enabled bool) *PeerConnection {
	t.Helper()

	settingEngine := SettingEngine{}
	settingEngine.EnableRTPOverQUIC(enabled)
	pc, err := NewAPI(WithSettingEngine(settingEngine)).NewPeerConnection(Configuration{})
	require.NoError(t, err)

	return pc
}

func addRoQTestMedia(t *testing.T, pc *PeerConnection) {
	t.Helper()

	_, err := pc.AddTransceiverFromKind(RTPCodecTypeVideo)
	require.NoError(t, err)
	_, err = pc.AddTransceiverFromKind(RTPCodecTypeAudio)
	require.NoError(t, err)
	_, err = pc.CreateDataChannel("data", nil)
	require.NoError(t, err)
}

// roqOffer creates an offer on pcOffer, applies modify to it and sets it as remote description on pcAnswer.
func roqOffer(t *testing.T, pcOffer, pcAnswer *PeerConnection, modify func(string) string) (SessionDescription, error) {
	t.Helper()

	offer, err := pcOffer.CreateOffer(nil)
	require.NoError(t, err)
	require.NoError(t, pcOffer.SetLocalDescription(offer))
	if modify != nil {
		offer.SDP = modify(offer.SDP)
	}

	return offer, pcAnswer.SetRemoteDescription(offer)
}

// roqAnswer creates an answer on pcAnswer, applies modify to it and sets it as remote description on pcOffer.
func roqAnswer(t *testing.T, pcOffer, pcAnswer *PeerConnection, modify func(string) string) (SessionDescription, error) {
	t.Helper()

	answer, err := pcAnswer.CreateAnswer(nil)
	require.NoError(t, err)
	require.NoError(t, pcAnswer.SetLocalDescription(answer))
	if modify != nil {
		answer.SDP = modify(answer.SDP)
	}

	return answer, pcOffer.SetRemoteDescription(answer)
}

func roqNegotiate(t *testing.T, pcOffer, pcAnswer *PeerConnection) (SessionDescription, SessionDescription) {
	t.Helper()

	offer, err := roqOffer(t, pcOffer, pcAnswer, nil)
	require.NoError(t, err)
	answer, err := roqAnswer(t, pcOffer, pcAnswer, nil)
	require.NoError(t, err)

	return offer, answer
}

func parseSDP(t *testing.T, desc SessionDescription) *sdp.SessionDescription {
	t.Helper()

	parsed, err := desc.Unmarshal()
	require.NoError(t, err)

	return parsed
}

func assertRoQMedia(t *testing.T, media *sdp.MediaDescription, flowID string) {
	t.Helper()

	assert.Equal(t, sdpRoQProtos, media.MediaName.Protos)
	assert.NotZero(t, media.MediaName.Port.Value)
	value, ok := media.Attribute(sdpAttributeRoQFlowID)
	assert.True(t, ok)
	assert.Equal(t, flowID, value)
	tlsID, ok := media.Attribute(sdpAttributeTLSID)
	assert.True(t, ok)
	assert.Len(t, tlsID, roqTLSIDLength)
	_, ok = media.Attribute(sdp.AttrKeyConnectionSetup)
	assert.True(t, ok)
	_, ok = media.Attribute(sdp.AttrKeyRTCPMux)
	assert.True(t, ok)
	_, ok = media.Attribute(sdp.AttrKeyCryptex)
	assert.False(t, ok)
}

func assertDataMedia(t *testing.T, media *sdp.MediaDescription) {
	t.Helper()

	assert.Equal(t, []string{"UDP", "DTLS", "SCTP"}, media.MediaName.Protos)
	assert.NotZero(t, media.MediaName.Port.Value)
	_, ok := media.Attribute(sdpAttributeRoQFlowID)
	assert.False(t, ok)
	_, ok = media.Attribute(sdpAttributeTLSID)
	assert.False(t, ok)
}

func assertNegotiatedRTPTransport(
	t *testing.T, pc *PeerConnection, kind rtpTransportKind, flowIDs map[string]uint64,
) {
	t.Helper()

	gotKind, gotFlowIDs := pc.negotiatedRTPTransport()
	assert.Equal(t, kind, gotKind)
	if len(flowIDs) == 0 {
		assert.Empty(t, gotFlowIDs)
	} else {
		assert.Equal(t, flowIDs, gotFlowIDs)
	}
}

func TestRoQOfferAnswer(t *testing.T) {
	skipWithoutSDPQUICProto(t)

	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	pcOffer := newRoQPeerConnection(t, true)
	pcAnswer := newRoQPeerConnection(t, true)
	defer closePairNow(t, pcOffer, pcAnswer)
	addRoQTestMedia(t, pcOffer)

	offer, answer := roqNegotiate(t, pcOffer, pcAnswer)

	parsedOffer := parseSDP(t, offer)
	require.Len(t, parsedOffer.MediaDescriptions, 3)
	assertRoQMedia(t, parsedOffer.MediaDescriptions[0], "0")
	assertRoQMedia(t, parsedOffer.MediaDescriptions[1], "0")
	assertDataMedia(t, parsedOffer.MediaDescriptions[2])
	_, ok := parsedOffer.Attribute(sdp.AttrKeyCryptex)
	assert.False(t, ok)
	_, _, err := extractFingerprint(parsedOffer)
	assert.NoError(t, err)
	setup, _ := parsedOffer.MediaDescriptions[0].Attribute(sdp.AttrKeyConnectionSetup)
	assert.Equal(t, sdp.ConnectionRoleActpass.String(), setup)

	parsedAnswer := parseSDP(t, answer)
	require.Len(t, parsedAnswer.MediaDescriptions, 3)
	assertRoQMedia(t, parsedAnswer.MediaDescriptions[0], "0")
	assertRoQMedia(t, parsedAnswer.MediaDescriptions[1], "0")
	assertDataMedia(t, parsedAnswer.MediaDescriptions[2])
	_, _, err = extractFingerprint(parsedAnswer)
	assert.NoError(t, err)
	setup, _ = parsedAnswer.MediaDescriptions[0].Attribute(sdp.AttrKeyConnectionSetup)
	assert.Equal(t, sdp.ConnectionRoleActive.String(), setup)
	group, _ := parsedAnswer.Attribute(sdp.AttrKeyGroup)
	assert.Equal(t, "BUNDLE 0 1 2", group)

	offerTLSID, _ := parsedOffer.MediaDescriptions[0].Attribute(sdpAttributeTLSID)
	answerTLSID, _ := parsedAnswer.MediaDescriptions[0].Attribute(sdpAttributeTLSID)
	assert.NotEqual(t, offerTLSID, answerTLSID)

	kind, err := extractTransportKind(parsedAnswer)
	assert.NoError(t, err)
	assert.Equal(t, rtpTransportKindRoQ, kind)

	flowIDs := map[string]uint64{"0": 0, "1": 0}
	assertNegotiatedRTPTransport(t, pcOffer, rtpTransportKindRoQ, flowIDs)
	assertNegotiatedRTPTransport(t, pcAnswer, rtpTransportKindRoQ, flowIDs)
}

func TestRoQAnswerEchoesRemoteFlowIDs(t *testing.T) {
	skipWithoutSDPQUICProto(t)

	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	pcOffer := newRoQPeerConnection(t, true)
	pcAnswer := newRoQPeerConnection(t, true)
	defer closePairNow(t, pcOffer, pcAnswer)
	addRoQTestMedia(t, pcOffer)

	// A remote offer may assign a distinct flow ID to each media section.
	_, err := roqOffer(t, pcOffer, pcAnswer, func(s string) string {
		s = strings.Replace(s, "a=roq-flow-id:0", "a=roq-flow-id:7", 1)

		return strings.Replace(s, "a=roq-flow-id:0", "a=roq-flow-id:4611686018427387903", 1)
	})
	require.NoError(t, err)

	answer, err := pcAnswer.CreateAnswer(nil)
	require.NoError(t, err)
	require.NoError(t, pcAnswer.SetLocalDescription(answer))

	parsedAnswer := parseSDP(t, answer)
	assertRoQMedia(t, parsedAnswer.MediaDescriptions[0], "7")
	assertRoQMedia(t, parsedAnswer.MediaDescriptions[1], "4611686018427387903")
	assertNegotiatedRTPTransport(t, pcAnswer, rtpTransportKindRoQ, map[string]uint64{"0": 7, "1": 4611686018427387903})

	// A re-offer keeps the flow IDs, a new media section joins the flow of the BUNDLE tag.
	_, err = pcAnswer.AddTransceiverFromKind(RTPCodecTypeVideo)
	require.NoError(t, err)
	reoffer, err := pcAnswer.CreateOffer(nil)
	require.NoError(t, err)
	parsedReoffer := parseSDP(t, reoffer)
	require.Len(t, parsedReoffer.MediaDescriptions, 4)
	assertRoQMedia(t, parsedReoffer.MediaDescriptions[0], "7")
	assertRoQMedia(t, parsedReoffer.MediaDescriptions[1], "4611686018427387903")
	assertRoQMedia(t, parsedReoffer.MediaDescriptions[3], "7")
}

func TestRoQRejectedWhenDisabled(t *testing.T) {
	skipWithoutSDPQUICProto(t)

	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	pcOffer := newRoQPeerConnection(t, true)
	pcAnswer := newRoQPeerConnection(t, false)
	defer closePairNow(t, pcOffer, pcAnswer)
	addRoQTestMedia(t, pcOffer)

	_, answer := roqNegotiate(t, pcOffer, pcAnswer)

	parsedAnswer := parseSDP(t, answer)
	require.Len(t, parsedAnswer.MediaDescriptions, 3)
	for _, media := range parsedAnswer.MediaDescriptions[:2] {
		assert.Equal(t, sdpRoQProtos, media.MediaName.Protos)
		assert.Zero(t, media.MediaName.Port.Value)
		_, ok := media.Attribute(sdpAttributeRoQFlowID)
		assert.False(t, ok)
	}
	assertDataMedia(t, parsedAnswer.MediaDescriptions[2])
	group, _ := parsedAnswer.Attribute(sdp.AttrKeyGroup)
	assert.Equal(t, "BUNDLE 2", group)

	assertNegotiatedRTPTransport(t, pcOffer, rtpTransportKindUnknown, nil)
	assertNegotiatedRTPTransport(t, pcAnswer, rtpTransportKindUnknown, nil)
}

func TestRoQRejectsUnsupportedProto(t *testing.T) {
	skipWithoutSDPQUICProto(t)

	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	pcOffer := newRoQPeerConnection(t, true)
	pcAnswer := newRoQPeerConnection(t, true)
	defer closePairNow(t, pcOffer, pcAnswer)
	addRoQTestMedia(t, pcOffer)

	_, err := roqOffer(t, pcOffer, pcAnswer, func(s string) string {
		return strings.ReplaceAll(s, "QUIC/RTP/AVPF", "QUIC/RTP/SAVPF")
	})
	require.NoError(t, err)

	answer, err := pcAnswer.CreateAnswer(nil)
	require.NoError(t, err)
	parsedAnswer := parseSDP(t, answer)
	for _, media := range parsedAnswer.MediaDescriptions[:2] {
		assert.Equal(t, []string{"QUIC", "RTP", "SAVPF"}, media.MediaName.Protos)
		assert.Zero(t, media.MediaName.Port.Value)
	}
}

func TestRoQClassicOfferWhenAnswererEnabled(t *testing.T) {
	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	pcOffer := newRoQPeerConnection(t, false)
	pcAnswer := newRoQPeerConnection(t, true)
	defer closePairNow(t, pcOffer, pcAnswer)
	addRoQTestMedia(t, pcOffer)

	offer, answer := roqNegotiate(t, pcOffer, pcAnswer)
	assert.NotContains(t, offer.SDP, "QUIC")
	assert.NotContains(t, answer.SDP, "QUIC")
	assert.NotContains(t, answer.SDP, sdpAttributeRoQFlowID)
	assert.NotContains(t, answer.SDP, sdpAttributeTLSID)

	assertNegotiatedRTPTransport(t, pcOffer, rtpTransportKindDTLSSRTP, nil)
	assertNegotiatedRTPTransport(t, pcAnswer, rtpTransportKindDTLSSRTP, nil)

	// The negotiated transport is kept when the RoQ enabled side offers.
	_, err := pcAnswer.AddTransceiverFromKind(RTPCodecTypeVideo)
	require.NoError(t, err)
	reoffer, _ := roqNegotiate(t, pcAnswer, pcOffer)
	assert.NotContains(t, reoffer.SDP, "QUIC")
	assert.Contains(t, reoffer.SDP, "UDP/TLS/RTP/SAVPF")
	assertNegotiatedRTPTransport(t, pcAnswer, rtpTransportKindDTLSSRTP, nil)
}

func TestRoQDefaultOfferUnchanged(t *testing.T) {
	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	pcOffer := newRoQPeerConnection(t, false)
	pcAnswer := newRoQPeerConnection(t, false)
	defer closePairNow(t, pcOffer, pcAnswer)
	addRoQTestMedia(t, pcOffer)

	offer, answer := roqNegotiate(t, pcOffer, pcAnswer)
	for _, desc := range []SessionDescription{offer, answer} {
		parsed := parseSDP(t, desc)
		for _, media := range parsed.MediaDescriptions[:2] {
			assert.Equal(t, []string{"UDP", "TLS", "RTP", "SAVPF"}, media.MediaName.Protos)
		}
		assert.NotContains(t, desc.SDP, sdpAttributeRoQFlowID)
		assert.NotContains(t, desc.SDP, sdpAttributeTLSID)
	}
	_, ok := parseSDP(t, offer).Attribute(sdp.AttrKeyCryptex)
	assert.True(t, ok)
}

func TestRoQRemoteDescriptionErrors(t *testing.T) {
	skipWithoutSDPQUICProto(t)

	replaceNth := func(text, old, replacement string, n int) string {
		idx := 0
		for range n {
			next := strings.Index(text[idx:], old)
			if next < 0 {
				return text
			}
			idx += next + len(old)
		}
		next := strings.Index(text[idx:], old)
		if next < 0 {
			return text
		}
		idx += next

		return text[:idx] + replacement + text[idx+len(old):]
	}

	offerCases := []struct {
		name   string
		modify func(string) string
		err    error
	}{
		{
			name: "mixed bundle",
			modify: func(s string) string {
				return replaceNth(s, "QUIC/RTP/AVPF", "UDP/TLS/RTP/SAVPF", 1)
			},
			err: errSDPRTPTransportKindMixed,
		},
		{
			name: "missing flow id",
			modify: func(s string) string {
				return strings.Replace(s, "a=roq-flow-id:0\r\n", "", 1)
			},
			err: errSDPRoQFlowIDMissing,
		},
		{
			name: "flow id with leading zero",
			modify: func(s string) string {
				return strings.Replace(s, "a=roq-flow-id:0", "a=roq-flow-id:01", 1)
			},
			err: errSDPRoQFlowIDInvalid,
		},
		{
			name: "flow id out of range",
			modify: func(s string) string {
				return strings.Replace(s, "a=roq-flow-id:0", "a=roq-flow-id:4611686018427387904", 1)
			},
			err: errSDPRoQFlowIDInvalid,
		},
	}
	for _, tc := range offerCases {
		t.Run("offer "+tc.name, func(t *testing.T) {
			pcOffer := newRoQPeerConnection(t, true)
			pcAnswer := newRoQPeerConnection(t, true)
			defer closePairNow(t, pcOffer, pcAnswer)
			addRoQTestMedia(t, pcOffer)

			_, err := roqOffer(t, pcOffer, pcAnswer, tc.modify)
			assert.ErrorIs(t, err, tc.err)
			assert.Equal(t, SignalingStateStable, pcAnswer.SignalingState())
		})
	}

	answerCases := []struct {
		name   string
		modify func(string) string
		err    error
	}{
		{
			name: "proto mismatch",
			modify: func(s string) string {
				return strings.ReplaceAll(s, "QUIC/RTP/AVPF", "UDP/TLS/RTP/SAVPF")
			},
			err: errSDPRTPTransportKindMismatch,
		},
		{
			name: "flow id mismatch",
			modify: func(s string) string {
				return strings.Replace(s, "a=roq-flow-id:0", "a=roq-flow-id:1", 1)
			},
			err: errSDPRoQFlowIDMismatch,
		},
	}
	for _, tc := range answerCases {
		t.Run("answer "+tc.name, func(t *testing.T) {
			pcOffer := newRoQPeerConnection(t, true)
			pcAnswer := newRoQPeerConnection(t, true)
			defer closePairNow(t, pcOffer, pcAnswer)
			addRoQTestMedia(t, pcOffer)

			_, err := roqOffer(t, pcOffer, pcAnswer, nil)
			require.NoError(t, err)
			_, err = roqAnswer(t, pcOffer, pcAnswer, tc.modify)
			assert.ErrorIs(t, err, tc.err)
			assert.Equal(t, SignalingStateHaveLocalOffer, pcOffer.SignalingState())
			assertNegotiatedRTPTransport(t, pcOffer, rtpTransportKindUnknown, nil)
		})
	}

	t.Run("answer with RoQ for a DTLS-SRTP offer", func(t *testing.T) {
		pcOffer := newRoQPeerConnection(t, false)
		pcAnswer := newRoQPeerConnection(t, false)
		defer closePairNow(t, pcOffer, pcAnswer)
		addRoQTestMedia(t, pcOffer)

		_, err := roqOffer(t, pcOffer, pcAnswer, nil)
		require.NoError(t, err)
		_, err = roqAnswer(t, pcOffer, pcAnswer, func(s string) string {
			return strings.ReplaceAll(s, "UDP/TLS/RTP/SAVPF", "QUIC/RTP/AVPF")
		})
		assert.ErrorIs(t, err, errSDPRTPTransportKindMismatch)
	})
}

func TestRoQRenegotiation(t *testing.T) {
	skipWithoutSDPQUICProto(t)

	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	pcOffer := newRoQPeerConnection(t, true)
	pcAnswer := newRoQPeerConnection(t, true)
	defer closePairNow(t, pcOffer, pcAnswer)
	addRoQTestMedia(t, pcOffer)

	roqNegotiate(t, pcOffer, pcAnswer)

	// The answerer re-offers with an additional media section in the same BUNDLE group.
	_, err := pcAnswer.AddTransceiverFromKind(RTPCodecTypeVideo)
	require.NoError(t, err)
	reoffer, err := pcAnswer.CreateOffer(nil)
	require.NoError(t, err)
	parsedReoffer := parseSDP(t, reoffer)
	require.Len(t, parsedReoffer.MediaDescriptions, 4)
	assertRoQMedia(t, parsedReoffer.MediaDescriptions[0], "0")
	assertRoQMedia(t, parsedReoffer.MediaDescriptions[1], "0")
	assertDataMedia(t, parsedReoffer.MediaDescriptions[2])
	assertRoQMedia(t, parsedReoffer.MediaDescriptions[3], "0")

	// The tls-id stays the same so the existing QUIC connection is kept.
	firstAnswer := pcAnswer.CurrentLocalDescription()
	require.NotNil(t, firstAnswer)
	firstTLSID, _ := parseSDP(t, *firstAnswer).MediaDescriptions[0].Attribute(sdpAttributeTLSID)
	reofferTLSID, _ := parsedReoffer.MediaDescriptions[3].Attribute(sdpAttributeTLSID)
	assert.Equal(t, firstTLSID, reofferTLSID)

	require.NoError(t, pcAnswer.SetLocalDescription(reoffer))
	require.NoError(t, pcOffer.SetRemoteDescription(reoffer))
	_, err = roqAnswer(t, pcAnswer, pcOffer, nil)
	require.NoError(t, err)
	flowIDs := map[string]uint64{"0": 0, "1": 0, "3": 0}
	assertNegotiatedRTPTransport(t, pcOffer, rtpTransportKindRoQ, flowIDs)
	assertNegotiatedRTPTransport(t, pcAnswer, rtpTransportKindRoQ, flowIDs)

	// A re-offer switching to DTLS-SRTP is refused.
	_, err = roqOffer(t, pcOffer, pcAnswer, func(s string) string {
		s = strings.ReplaceAll(s, "QUIC/RTP/AVPF", "UDP/TLS/RTP/SAVPF")

		return strings.ReplaceAll(s, "a=roq-flow-id:0\r\n", "")
	})
	assert.ErrorIs(t, err, errSDPRTPTransportKindChanged)
	assertNegotiatedRTPTransport(t, pcAnswer, rtpTransportKindRoQ, flowIDs)
}

func TestRoQFlowIDFromMedia(t *testing.T) {
	for _, tc := range []struct {
		value  string
		flowID uint64
		err    error
	}{
		{value: "0", flowID: 0},
		{value: "4", flowID: 4},
		{value: "4611686018427387903", flowID: roqMaxFlowID},
		{value: "4611686018427387904", err: errSDPRoQFlowIDInvalid},
		{value: "00", err: errSDPRoQFlowIDInvalid},
		{value: "-1", err: errSDPRoQFlowIDInvalid},
		{value: "", err: errSDPRoQFlowIDInvalid},
		{value: "abc", err: errSDPRoQFlowIDInvalid},
	} {
		media := (&sdp.MediaDescription{}).WithValueAttribute(sdpAttributeRoQFlowID, tc.value)
		flowID, err := roqFlowIDFromMedia(media)
		if tc.err != nil {
			assert.ErrorIs(t, err, tc.err, tc.value)
		} else {
			assert.NoError(t, err, tc.value)
			assert.Equal(t, tc.flowID, flowID, tc.value)
		}
	}

	_, err := roqFlowIDFromMedia(&sdp.MediaDescription{})
	assert.ErrorIs(t, err, errSDPRoQFlowIDMissing)
}

func TestExtractTransportKind(t *testing.T) {
	media := func(kind string, port int, protos ...string) *sdp.MediaDescription {
		return &sdp.MediaDescription{MediaName: sdp.MediaName{
			Media: kind, Port: sdp.RangedPort{Value: port}, Protos: protos,
		}}
	}
	roq := media("video", 9, sdpRoQProtos...)
	dtlsSRTP := media("audio", 9, "UDP", "TLS", "RTP", "SAVPF")
	rejectedDTLSSRTP := media("audio", 0, "UDP", "TLS", "RTP", "SAVPF")
	bundleOnlyDTLSSRTP := media("audio", 0, "UDP", "TLS", "RTP", "SAVPF").WithPropertyAttribute("bundle-only")
	data := media(mediaSectionApplication, 9, "UDP", "DTLS", "SCTP")

	for _, tc := range []struct {
		name  string
		media []*sdp.MediaDescription
		kind  rtpTransportKind
		err   error
	}{
		{name: "empty", kind: rtpTransportKindUnknown},
		{name: "data only", media: []*sdp.MediaDescription{data}, kind: rtpTransportKindUnknown},
		{name: "DTLS-SRTP", media: []*sdp.MediaDescription{dtlsSRTP, data}, kind: rtpTransportKindDTLSSRTP},
		{name: "RoQ", media: []*sdp.MediaDescription{roq, data}, kind: rtpTransportKindRoQ},
		{name: "RoQ and rejected", media: []*sdp.MediaDescription{roq, rejectedDTLSSRTP}, kind: rtpTransportKindRoQ},
		{name: "mixed", media: []*sdp.MediaDescription{roq, dtlsSRTP}, err: errSDPRTPTransportKindMixed},
		{name: "mixed bundle-only", media: []*sdp.MediaDescription{roq, bundleOnlyDTLSSRTP}, err: errSDPRTPTransportKindMixed},
	} {
		kind, err := extractTransportKind(&sdp.SessionDescription{MediaDescriptions: tc.media})
		assert.ErrorIs(t, err, tc.err, tc.name)
		assert.Equal(t, tc.kind, kind, tc.name)
	}
}
