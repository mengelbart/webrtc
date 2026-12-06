// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"time"
)

// QUICStack establishes QUIC connections for RTP over QUIC on top of an ICE transport.
// It is provided by the user through SettingEngine.SetQUICStack, for example as an
// adapter around a QUIC library.
//
// The net.PacketConn passed to Dial and Accept is shared with STUN, DTLS and RTP
// as described in RFC 9443, so the implementation must not grease the QUIC bit
// (RFC 9287). It must keep the certificate verification and ALPN settings of tlsConf.
type QUICStack interface {
	// Dial runs the client side of a QUIC handshake with the peer at remoteAddr on conn.
	Dial(
		ctx context.Context, conn net.PacketConn, remoteAddr net.Addr, tlsConf *tls.Config, conf QUICConfig,
	) (QUICConnection, error)

	// Accept runs the server side of a QUIC handshake on conn and returns the first
	// connection established by the peer.
	Accept(ctx context.Context, conn net.PacketConn, tlsConf *tls.Config, conf QUICConfig) (QUICConnection, error)
}

// QUICConfig holds the QUIC transport options requested by pion.
type QUICConfig struct {
	// EnableDatagrams enables the QUIC DATAGRAM extension (RFC 9221).
	EnableDatagrams bool
}

// QUICConnection is an established QUIC connection returned by a QUICStack.
type QUICConnection interface {
	// SendDatagram sends b as an unreliable QUIC DATAGRAM frame.
	// It returns a *QUICDatagramTooLargeError if b does not fit into a single packet.
	SendDatagram(b []byte) error

	// ReceiveDatagram blocks until a DATAGRAM frame is received or ctx is done.
	ReceiveDatagram(ctx context.Context) ([]byte, error)

	// OpenUniStream opens a new unidirectional stream, blocking until flow control allows it.
	OpenUniStream(ctx context.Context) (QUICSendStream, error)

	// AcceptUniStream blocks until the peer opens a unidirectional stream or ctx is done.
	AcceptUniStream(ctx context.Context) (QUICReceiveStream, error)

	// CloseWithError closes the connection with an application error code and reason
	// and releases all resources of the connection. The net.PacketConn passed to the
	// QUICStack is closed by pion afterwards.
	CloseWithError(code uint64, reason string) error

	// Context returns a context that is canceled when the connection is closed.
	Context() context.Context

	// ConnectionState returns the negotiated connection parameters.
	ConnectionState() QUICConnectionState

	// Stats returns current connection statistics.
	Stats() QUICConnectionStats
}

// QUICSendStream is the sending side of a unidirectional QUIC stream.
type QUICSendStream interface {
	io.WriteCloser

	// CancelWrite aborts sending on the stream with an application error code.
	CancelWrite(code uint64)
}

// QUICReceiveStream is the receiving side of a unidirectional QUIC stream.
type QUICReceiveStream interface {
	io.Reader

	// CancelRead aborts receiving on the stream with an application error code.
	CancelRead(code uint64)
}

// QUICConnectionState describes the negotiated parameters of a QUICConnection.
type QUICConnectionState struct {
	// TLS is the state of the TLS 1.3 handshake, including ALPN and peer certificates.
	TLS tls.ConnectionState

	// SupportsDatagrams reports whether both endpoints negotiated the DATAGRAM extension.
	SupportsDatagrams bool
}

// QUICConnectionStats holds round-trip time estimates of a QUICConnection (RFC 9002).
type QUICConnectionStats struct {
	MinRTT      time.Duration
	LatestRTT   time.Duration
	SmoothedRTT time.Duration
}

// QUICDatagramTooLargeError is returned by QUICConnection.SendDatagram when a DATAGRAM
// payload exceeds the size the connection can currently send.
type QUICDatagramTooLargeError struct {
	// MaxPayloadSize is the largest DATAGRAM payload the connection can currently send.
	MaxPayloadSize int
}

func (e *QUICDatagramTooLargeError) Error() string {
	return fmt.Sprintf("QUIC DATAGRAM too large, maximum payload size is %d", e.MaxPayloadSize)
}
