// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package webrtc

// QUICTransportState indicates the QUIC transport establishment state.
type QUICTransportState int

const (
	// QUICTransportStateUnknown is the enum's zero-value.
	QUICTransportStateUnknown QUICTransportState = iota

	// QUICTransportStateNew indicates that QUIC has not started negotiating yet.
	QUICTransportStateNew

	// QUICTransportStateConnecting indicates that the QUIC handshake is in progress.
	QUICTransportStateConnecting

	// QUICTransportStateConnected indicates that the QUIC handshake completed
	// and the remote certificate matched a signaled fingerprint.
	QUICTransportStateConnected

	// QUICTransportStateClosed indicates that the connection was closed locally or by the peer.
	QUICTransportStateClosed

	// QUICTransportStateFailed indicates that the handshake failed or the connection broke.
	QUICTransportStateFailed
)

const (
	quicTransportStateNewStr        = "new"
	quicTransportStateConnectingStr = "connecting"
	quicTransportStateConnectedStr  = "connected"
	quicTransportStateClosedStr     = "closed"
	quicTransportStateFailedStr     = "failed"
)

func (t QUICTransportState) String() string {
	switch t {
	case QUICTransportStateNew:
		return quicTransportStateNewStr
	case QUICTransportStateConnecting:
		return quicTransportStateConnectingStr
	case QUICTransportStateConnected:
		return quicTransportStateConnectedStr
	case QUICTransportStateClosed:
		return quicTransportStateClosedStr
	case QUICTransportStateFailed:
		return quicTransportStateFailedStr
	default:
		return ErrUnknownType.Error()
	}
}
