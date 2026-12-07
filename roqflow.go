// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

// RoQFlow is one RTP over QUIC flow of a QUICTransport.
// RTPSenders and RTPReceivers on the same flow share its RTP and RTCP packets.
type RoQFlow struct {
	transport *roqFlowTransport
}

// Flow returns the RoQ flow with the given flow ID, opening it on first use.
// Both peers must use the same flow ID for a sender and its receiver.
func (t *QUICTransport) Flow(flowID uint64) (*RoQFlow, error) {
	flow, err := t.flowTransport(flowID)
	if err != nil {
		return nil, err
	}

	return flow.public, nil
}

// ID returns the flow ID.
func (f *RoQFlow) ID() uint64 {
	return f.transport.id
}

// Transport returns the QUICTransport that carries the flow.
func (f *RoQFlow) Transport() *QUICTransport {
	return f.transport.transport
}

// MaxRTPPacketSize returns the largest RTP packet that fits into a single QUIC DATAGRAM of the flow.
func (f *RoQFlow) MaxRTPPacketSize() int {
	return f.transport.maxRTPPacketSize()
}
