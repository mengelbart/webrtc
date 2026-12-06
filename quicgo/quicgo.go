// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

// Package quicgo implements webrtc.QUICStack with quic-go for RTP over QUIC.
package quicgo

import (
	"context"
	"crypto/tls"
	"errors"
	"net"

	"github.com/pion/webrtc/v4"
	"github.com/quic-go/quic-go"
)

// Stack is a webrtc.QUICStack backed by quic-go.
type Stack struct {
	// Config is the base quic-go configuration, nil selects the quic-go defaults.
	// EnableDatagrams is taken from the webrtc.QUICConfig and bidirectional streams are refused.
	Config *quic.Config
}

var _ webrtc.QUICStack = (*Stack)(nil)

func (s *Stack) config(conf webrtc.QUICConfig) *quic.Config {
	var cfg *quic.Config
	if s.Config != nil {
		cfg = s.Config.Clone()
	} else {
		cfg = &quic.Config{}
	}
	cfg.EnableDatagrams = conf.EnableDatagrams
	// RoQ only uses unidirectional streams (draft-ietf-avtcore-rtp-over-quic-14, section 5.2).
	cfg.MaxIncomingStreams = -1

	return cfg
}

// Dial runs the client side of a QUIC handshake on conn.
func (s *Stack) Dial(
	ctx context.Context, conn net.PacketConn, remoteAddr net.Addr, tlsConf *tls.Config, conf webrtc.QUICConfig,
) (webrtc.QUICConnection, error) {
	transport := &quic.Transport{Conn: conn}
	qconn, err := transport.Dial(ctx, remoteAddr, tlsConf, s.config(conf))
	if err != nil {
		_ = transport.Close()

		return nil, err
	}

	return &connection{conn: qconn, transport: transport}, nil
}

// Accept runs the server side of a QUIC handshake on conn and returns the first connection.
func (s *Stack) Accept(
	ctx context.Context, conn net.PacketConn, tlsConf *tls.Config, conf webrtc.QUICConfig,
) (webrtc.QUICConnection, error) {
	transport := &quic.Transport{Conn: conn}
	listener, err := transport.Listen(tlsConf, s.config(conf))
	if err != nil {
		_ = transport.Close()

		return nil, err
	}
	qconn, err := listener.Accept(ctx)
	// Closing the listener keeps the accepted connection and refuses further handshakes.
	_ = listener.Close()
	if err != nil {
		_ = transport.Close()

		return nil, err
	}

	return &connection{conn: qconn, transport: transport}, nil
}

type connection struct {
	conn      *quic.Conn
	transport *quic.Transport
}

func (c *connection) SendDatagram(b []byte) error {
	err := c.conn.SendDatagram(b)
	if tooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
		return &webrtc.QUICDatagramTooLargeError{MaxPayloadSize: int(tooLarge.MaxDatagramPayloadSize)}
	}

	return err
}

func (c *connection) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return c.conn.ReceiveDatagram(ctx)
}

func (c *connection) OpenUniStream(ctx context.Context) (webrtc.QUICSendStream, error) {
	stream, err := c.conn.OpenUniStreamSync(ctx)
	if err != nil {
		return nil, err
	}

	return sendStream{stream}, nil
}

func (c *connection) AcceptUniStream(ctx context.Context) (webrtc.QUICReceiveStream, error) {
	stream, err := c.conn.AcceptUniStream(ctx)
	if err != nil {
		return nil, err
	}

	return receiveStream{stream}, nil
}

func (c *connection) CloseWithError(code uint64, reason string) error {
	err := c.conn.CloseWithError(quic.ApplicationErrorCode(code), reason)

	return errors.Join(err, c.transport.Close())
}

func (c *connection) Context() context.Context {
	return c.conn.Context()
}

func (c *connection) ConnectionState() webrtc.QUICConnectionState {
	state := c.conn.ConnectionState()

	return webrtc.QUICConnectionState{
		TLS:               state.TLS,
		SupportsDatagrams: state.SupportsDatagrams.Local && state.SupportsDatagrams.Remote,
	}
}

func (c *connection) Stats() webrtc.QUICConnectionStats {
	stats := c.conn.ConnectionStats()

	return webrtc.QUICConnectionStats{
		MinRTT:      stats.MinRTT,
		LatestRTT:   stats.LatestRTT,
		SmoothedRTT: stats.SmoothedRTT,
	}
}

type sendStream struct {
	*quic.SendStream
}

func (s sendStream) CancelWrite(code uint64) {
	s.SendStream.CancelWrite(quic.StreamErrorCode(code))
}

type receiveStream struct {
	*quic.ReceiveStream
}

func (s receiveStream) CancelRead(code uint64) {
	s.ReceiveStream.CancelRead(quic.StreamErrorCode(code))
}
