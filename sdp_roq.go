// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/pion/randutil"
	"github.com/pion/sdp/v3"
)

// RTP over QUIC signaling follows draft-ietf-avtcore-sdp-roq-00 and draft-ietf-avtcore-rtp-over-quic-14.
const (
	sdpAttributeRoQFlowID = "roq-flow-id"
	sdpAttributeTLSID     = "tls-id"
	sdpProtoQUIC          = "QUIC"
	roqMaxFlowID          = 1<<62 - 1
	roqTLSIDLength        = 32
	roqTLSIDRunes         = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

// sdpRoQProtos is the m-line proto used for RTP over QUIC media.
var sdpRoQProtos = []string{sdpProtoQUIC, "RTP", "AVPF"} //nolint:gochecknoglobals

// rtpTransportKind is the transport carrying audio and video of a PeerConnection.
type rtpTransportKind int

const (
	rtpTransportKindUnknown rtpTransportKind = iota
	rtpTransportKindDTLSSRTP
	rtpTransportKindRoQ
)

func (k rtpTransportKind) String() string {
	switch k {
	case rtpTransportKindDTLSSRTP:
		return "DTLS-SRTP"
	case rtpTransportKindRoQ:
		return "RoQ"
	default:
		return ErrUnknownType.Error()
	}
}

func isRoQProto(protos []string) bool {
	return len(protos) > 0 && protos[0] == sdpProtoQUIC
}

// mediaTransportKind returns the RTP transport kind of an active audio or video media section.
func mediaTransportKind(media *sdp.MediaDescription) rtpTransportKind {
	if NewRTPCodecType(media.MediaName.Media) == 0 {
		return rtpTransportKindUnknown
	}
	if _, bundleOnly := media.Attribute("bundle-only"); media.MediaName.Port.Value == 0 && !bundleOnly {
		return rtpTransportKindUnknown
	}
	if isRoQProto(media.MediaName.Protos) {
		return rtpTransportKindRoQ
	}

	return rtpTransportKindDTLSSRTP
}

// roqFlowIDFromMedia parses the roq-flow-id attribute of a media section.
func roqFlowIDFromMedia(media *sdp.MediaDescription) (uint64, error) {
	value, ok := media.Attribute(sdpAttributeRoQFlowID)
	if !ok {
		return 0, fmt.Errorf("%w: mid %q", errSDPRoQFlowIDMissing, getMidValue(media))
	}
	flowID, err := strconv.ParseUint(value, 10, 64)
	if err != nil || flowID > roqMaxFlowID || (len(value) > 1 && value[0] == '0') {
		return 0, fmt.Errorf("%w: %q", errSDPRoQFlowIDInvalid, value)
	}

	return flowID, nil
}

// extractTransportKind returns the RTP transport kind shared by all active audio and video media sections.
func extractTransportKind(desc *sdp.SessionDescription) (rtpTransportKind, error) {
	kind := rtpTransportKindUnknown
	for _, media := range desc.MediaDescriptions {
		mediaKind := mediaTransportKind(media)
		if mediaKind == rtpTransportKindUnknown {
			continue
		}
		if kind != rtpTransportKindUnknown && kind != mediaKind {
			return rtpTransportKindUnknown, errSDPRTPTransportKindMixed
		}
		kind = mediaKind
	}

	return kind, nil
}

// extractRoQFlowIDs returns the roq-flow-id of every active RoQ media section by MID.
func extractRoQFlowIDs(desc *sdp.SessionDescription) (map[string]uint64, error) {
	flowIDs := map[string]uint64{}
	for _, media := range desc.MediaDescriptions {
		if mediaTransportKind(media) != rtpTransportKindRoQ {
			continue
		}
		flowID, err := roqFlowIDFromMedia(media)
		if err != nil {
			return nil, err
		}
		flowIDs[getMidValue(media)] = flowID
	}

	return flowIDs, nil
}

// acceptsRoQMedia reports whether a remote RoQ media section can be accepted.
func (pc *PeerConnection) acceptsRoQMedia(media *sdp.MediaDescription) bool {
	return pc.api.settingEngine.rtpOverQUIC && slices.Equal(media.MediaName.Protos, sdpRoQProtos)
}

// offerRTPTransportKind returns the RTP transport kind for media sections of a local offer.
//
// requires the caller holds pc.mu.
func (pc *PeerConnection) offerRTPTransportKind() rtpTransportKind {
	switch {
	case pc.rtpTransportKind != rtpTransportKindUnknown:
		return pc.rtpTransportKind
	case pc.api.settingEngine.rtpOverQUIC:
		return rtpTransportKindRoQ
	default:
		return rtpTransportKindDTLSSRTP
	}
}

// getRoQTLSID returns the tls-id of the local RoQ endpoint.
//
// requires the caller holds pc.mu.
func (pc *PeerConnection) getRoQTLSID() (string, error) {
	if pc.roqTLSID == "" {
		tlsID, err := randutil.GenerateCryptoRandomString(roqTLSIDLength, roqTLSIDRunes)
		if err != nil {
			return "", err
		}
		pc.roqTLSID = tlsID
	}

	return pc.roqTLSID, nil
}

// offerRoQFlowID returns the roq-flow-id for a media section of a local offer.
//
// requires the caller holds pc.mu.
func (pc *PeerConnection) offerRoQFlowID(mid string) uint64 {
	if flowID, ok := pc.roqFlowIDs[mid]; ok {
		return flowID
	}

	return pc.roqBundleFlowID
}

// validateRemoteRTPTransport checks the RTP transport of a remote description against
// the local offer and the transport negotiated so far.
//
// requires the caller holds pc.mu.
func (pc *PeerConnection) validateRemoteRTPTransport(remote, localOffer *SessionDescription) error {
	isAnswer := remote.Type == SDPTypeAnswer || remote.Type == SDPTypePranswer
	offeredMedia := map[string]*sdp.MediaDescription{}
	if isAnswer {
		offeredMedia = mediaDescriptionsByMID(localOffer)
	}

	kind := rtpTransportKindUnknown
	for _, media := range remote.parsed.MediaDescriptions {
		mediaKind := mediaTransportKind(media)
		if mediaKind == rtpTransportKindUnknown || (!isAnswer && !pc.acceptsRemoteOfferMedia(media)) {
			continue
		}
		if err := pc.validateRemoteMediaTransport(media, offeredMedia[getMidValue(media)]); err != nil {
			return err
		}
		if kind != rtpTransportKindUnknown && kind != mediaKind {
			return errSDPRTPTransportKindMixed
		}
		kind = mediaKind
	}

	return pc.checkRTPTransportKindChange(kind)
}

// checkRTPTransportKindChange returns an error if kind differs from the negotiated RTP transport kind.
//
// requires the caller holds pc.mu.
func (pc *PeerConnection) checkRTPTransportKindChange(kind rtpTransportKind) error {
	if kind != rtpTransportKindUnknown && pc.rtpTransportKind != rtpTransportKindUnknown && kind != pc.rtpTransportKind {
		return fmt.Errorf("%w: %s to %s", errSDPRTPTransportKindChanged, pc.rtpTransportKind, kind)
	}

	return nil
}

func mediaDescriptionsByMID(desc *SessionDescription) map[string]*sdp.MediaDescription {
	byMID := map[string]*sdp.MediaDescription{}
	if desc == nil || desc.parsed == nil {
		return byMID
	}
	for _, media := range desc.parsed.MediaDescriptions {
		byMID[getMidValue(media)] = media
	}

	return byMID
}

// acceptsRemoteOfferMedia reports whether a remote offer media section is not rejected for its transport.
func (pc *PeerConnection) acceptsRemoteOfferMedia(media *sdp.MediaDescription) bool {
	return !isRoQProto(media.MediaName.Protos) || pc.acceptsRoQMedia(media)
}

// validateRemoteMediaTransport checks the RTP transport of an active remote media section
// against the offered media section, if any.
func (pc *PeerConnection) validateRemoteMediaTransport(media, offered *sdp.MediaDescription) error {
	isRoQ := isRoQProto(media.MediaName.Protos)
	switch {
	case offered != nil && isRoQProto(offered.MediaName.Protos) != isRoQ:
		return errSDPRTPTransportKindMismatch
	case !isRoQ:
		return nil
	case !pc.acceptsRoQMedia(media):
		return errSDPRTPTransportKindMismatch
	}

	flowID, err := roqFlowIDFromMedia(media)
	if err != nil {
		return err
	}
	if offered != nil {
		if offeredFlowID, err := roqFlowIDFromMedia(offered); err == nil && offeredFlowID != flowID {
			return errSDPRoQFlowIDMismatch
		}
	}

	return nil
}

// rtpTransportNegotiation is the RTP transport negotiated by an answer.
type rtpTransportNegotiation struct {
	kind         rtpTransportKind
	flowIDs      map[string]uint64
	bundleFlowID uint64
}

// rtpTransportFromAnswer returns the RTP transport negotiated by an answer, or nil if desc
// is not an answer or has no active audio or video.
func rtpTransportFromAnswer(desc *SessionDescription) (*rtpTransportNegotiation, error) {
	if desc.Type != SDPTypeAnswer && desc.Type != SDPTypePranswer {
		return nil, nil //nolint:nilnil
	}
	kind, err := extractTransportKind(desc.parsed)
	if err != nil || kind == rtpTransportKindUnknown {
		return nil, err
	}
	flowIDs, err := extractRoQFlowIDs(desc.parsed)
	if err != nil {
		return nil, err
	}

	negotiation := &rtpTransportNegotiation{kind: kind, flowIDs: flowIDs}
	for _, media := range desc.parsed.MediaDescriptions {
		if flowID, ok := flowIDs[getMidValue(media)]; ok {
			negotiation.bundleFlowID = flowID

			break
		}
	}

	return negotiation, nil
}

// setRTPTransport stores a negotiated RTP transport, a nil negotiation keeps the current one.
func (pc *PeerConnection) setRTPTransport(negotiation *rtpTransportNegotiation) {
	if negotiation == nil {
		return
	}

	pc.mu.Lock()
	defer pc.mu.Unlock()

	pc.rtpTransportKind = negotiation.kind
	pc.roqFlowIDs = negotiation.flowIDs
	pc.roqBundleFlowID = negotiation.bundleFlowID
}

// negotiatedRTPTransport returns the negotiated RTP transport kind and RoQ flow IDs by MID.
func (pc *PeerConnection) negotiatedRTPTransport() (rtpTransportKind, map[string]uint64) {
	pc.mu.RLock()
	defer pc.mu.RUnlock()

	return pc.rtpTransportKind, maps.Clone(pc.roqFlowIDs)
}

// setMediaSectionsRTPTransport sets the RTP transport of the audio and video sections of a local description.
//
// requires the caller holds pc.mu.
func (pc *PeerConnection) setMediaSectionsRTPTransport(sections []mediaSection, isOffer bool) error {
	isRoQOffer := isOffer && pc.offerRTPTransportKind() == rtpTransportKindRoQ
	for i := range sections {
		section := &sections[i]
		switch {
		case section.data:
			continue
		case isRoQOffer:
			section.roqFlowID = pc.offerRoQFlowID(section.id)
		case section.remoteOffer != nil && isRoQProto(section.remoteOffer.MediaName.Protos):
			if !pc.acceptsRemoteOfferMedia(section.remoteOffer) {
				section.rejected = true

				continue
			}
			section.roqFlowID, _ = roqFlowIDFromMedia(section.remoteOffer)
		default:
			continue
		}

		tlsID, err := pc.getRoQTLSID()
		if err != nil {
			return err
		}
		section.roq = true
		section.roqTLSID = tlsID
	}

	return nil
}
