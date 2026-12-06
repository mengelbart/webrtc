// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

import (
	"errors"
	"fmt"
)

// ErrorCode is a RoQ application error code used for CONNECTION_CLOSE,
// RESET_STREAM and STOP_SENDING (draft section 7).
type ErrorCode uint64

// RoQ error codes (draft section 16.2).
const (
	ErrorCodeNoError          ErrorCode = 0x00
	ErrorCodeGeneralError     ErrorCode = 0x01
	ErrorCodeInternalError    ErrorCode = 0x02
	ErrorCodePacketError      ErrorCode = 0x03
	ErrorCodeStreamCreation   ErrorCode = 0x04
	ErrorCodeFrameCancelled   ErrorCode = 0x05
	ErrorCodeUnknownFlowID    ErrorCode = 0x06
	ErrorCodeExpectationUnmet ErrorCode = 0x07
)

func (c ErrorCode) String() string {
	switch c {
	case ErrorCodeNoError:
		return "ROQ_NO_ERROR"
	case ErrorCodeGeneralError:
		return "ROQ_GENERAL_ERROR"
	case ErrorCodeInternalError:
		return "ROQ_INTERNAL_ERROR"
	case ErrorCodePacketError:
		return "ROQ_PACKET_ERROR"
	case ErrorCodeStreamCreation:
		return "ROQ_STREAM_CREATION_ERROR"
	case ErrorCodeFrameCancelled:
		return "ROQ_FRAME_CANCELLED" //nolint:misspell // name from the draft
	case ErrorCodeUnknownFlowID:
		return "ROQ_UNKNOWN_FLOW_ID"
	case ErrorCodeExpectationUnmet:
		return "ROQ_EXPECTATION_UNMET"
	default:
		return fmt.Sprintf("ROQ_ERROR(0x%x)", uint64(c))
	}
}

var (
	// ErrVarintTooLarge indicates a value that exceeds MaxVarint.
	ErrVarintTooLarge = errors.New("roq: varint value too large")
	// ErrVarintTruncated indicates a buffer that ends inside a varint.
	ErrVarintTruncated = errors.New("roq: truncated varint")
	// ErrEmptyPacket indicates a frame without an RTP or RTCP packet.
	ErrEmptyPacket = errors.New("roq: empty packet")
	// ErrPacketTooLarge indicates a stream packet that exceeds the maximum packet size.
	ErrPacketTooLarge = errors.New("roq: packet too large")
	// ErrInvalidPacket indicates a payload that is neither RTP nor RTCP.
	ErrInvalidPacket = errors.New("roq: payload is neither RTP nor RTCP")
	// ErrFlowExists indicates that a flow with the same identifier is already open.
	ErrFlowExists = errors.New("roq: flow already exists")
	// ErrFlowClosed indicates an operation on a closed flow.
	ErrFlowClosed = errors.New("roq: flow closed")
	// ErrSessionClosed indicates an operation on a closed session.
	ErrSessionClosed = errors.New("roq: session closed")
	// ErrInvalidSendMode indicates an unknown SendMode value.
	ErrInvalidSendMode = errors.New("roq: invalid send mode")
)
