// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

import (
	"context"
	"io"
)

// DatagramConn sends and receives QUIC DATAGRAM frames (RFC 9221).
type DatagramConn interface {
	// SendDatagram sends b as a single DATAGRAM. It must not retain b after returning.
	SendDatagram(b []byte) error
	// ReceiveDatagram blocks until a DATAGRAM arrives, ctx is done or the connection closes.
	// The caller takes ownership of the returned slice.
	ReceiveDatagram(ctx context.Context) ([]byte, error)
}

// SendStream is the sending side of a unidirectional QUIC stream.
type SendStream interface {
	io.Writer
	// Close ends the stream cleanly (FIN).
	Close() error
	// CancelWrite aborts the stream with RESET_STREAM.
	CancelWrite(code ErrorCode)
}

// ReceiveStream is the receiving side of a unidirectional QUIC stream.
type ReceiveStream interface {
	io.Reader
	// CancelRead aborts reading with STOP_SENDING and unblocks pending reads.
	CancelRead(code ErrorCode)
}

// StreamConn opens and accepts unidirectional QUIC streams.
type StreamConn interface {
	// OpenUniStream opens a unidirectional stream, blocking until the peer's stream limit allows it.
	OpenUniStream(ctx context.Context) (SendStream, error)
	// AcceptUniStream blocks until the peer opens a unidirectional stream, ctx is done or the connection closes.
	AcceptUniStream(ctx context.Context) (ReceiveStream, error)
}

// Conn is a QUIC connection negotiated for RoQ.
// Implementations reject bidirectional streams with ErrorCodeStreamCreation (draft section 5.2).
type Conn interface {
	DatagramConn
	StreamConn
	// CloseWithError closes the connection with CONNECTION_CLOSE.
	CloseWithError(code ErrorCode, reason string) error
}
