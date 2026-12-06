// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

// PacketType is the kind of packet carried in a RoQ frame.
type PacketType int

// Packet types.
const (
	PacketTypeInvalid PacketType = iota
	PacketTypeRTP
	PacketTypeRTCP
)

const (
	rtpVersion       = 2
	rtpHeaderSize    = 12
	rtcpHeaderSize   = 4
	rtcpPayloadMin   = 192
	rtcpPayloadMax   = 223
	versionShift     = 6
	minClassifyBytes = 2
)

func (t PacketType) String() string {
	switch t {
	case PacketTypeRTP:
		return "RTP"
	case PacketTypeRTCP:
		return "RTCP"
	default:
		return "invalid"
	}
}

// Classify distinguishes RTP from RTCP as in RFC 5761, section 4.
// Packets with a version other than 2 or shorter than the fixed header are invalid.
func Classify(pkt []byte) PacketType {
	if len(pkt) < minClassifyBytes || pkt[0]>>versionShift != rtpVersion {
		return PacketTypeInvalid
	}
	if pkt[1] >= rtcpPayloadMin && pkt[1] <= rtcpPayloadMax {
		if len(pkt) < rtcpHeaderSize {
			return PacketTypeInvalid
		}

		return PacketTypeRTCP
	}
	if len(pkt) < rtpHeaderSize {
		return PacketTypeInvalid
	}

	return PacketTypeRTP
}
