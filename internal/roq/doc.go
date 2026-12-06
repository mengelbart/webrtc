// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

// Package roq implements RTP over QUIC (RoQ) framing and flow multiplexing
// as specified in draft-ietf-avtcore-rtp-over-quic-14
// (https://datatracker.ietf.org/doc/draft-ietf-avtcore-rtp-over-quic/14/).
//
// Every QUIC DATAGRAM and every unidirectional QUIC stream starts with a flow
// identifier encoded as a QUIC variable-length integer (RFC 9000, section 16).
// A DATAGRAM carries exactly one RTP or RTCP packet after the flow identifier.
// A stream carries a sequence of length-prefixed RTP or RTCP packets.
// RTP and RTCP sharing a flow identifier are distinguished as in RFC 5761.
//
// The package does not depend on a QUIC implementation. A Session runs on top
// of the Conn interface, which an adapter implements for a concrete QUIC stack.
package roq
