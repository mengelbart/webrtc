// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"time"

	"github.com/pion/interceptor"
	"github.com/pion/rtcp"
	"github.com/pion/rtp"
)

// rtpTransport carries RTP and RTCP for RTPSenders, RTPReceivers and the PeerConnection.
type rtpTransport interface {
	// ready is closed once streams can be opened.
	ready() <-chan struct{}
	// want starts the transport now, or once the underlying connection is up.
	want() error

	openRTPWriteStream() (rtpStreamWriter, error)
	openRTCPReadStream(ssrc SSRC) (rtcpStreamReader, error)
	// streamsForSSRC opens the read streams of a SSRC and binds them to the interceptors.
	streamsForSSRC(ssrc SSRC, streamInfo *interceptor.StreamInfo) (*streamsForSSRCResult, error)

	// acceptRTPStream blocks until RTP of an unknown SSRC arrives and opens its RTCP stream.
	acceptRTPStream() (rtpStreamReader, rtcpStreamReader, SSRC, error)
	// acceptRTCPStream blocks until RTCP of an unknown SSRC arrives.
	acceptRTCPStream() (rtcpStreamReader, SSRC, error)

	// storeSimulcastStream keeps accepted streams so that stopping the transport closes them.
	// It returns false if the transport has already stopped.
	storeSimulcastStream(rtpStream rtpStreamReader, rtcpStream rtcpStreamReader) bool
	removeSimulcastStream(rtpStream rtpStreamReader)

	WriteRTCP(pkts []rtcp.Packet) (int, error)
}

// rtpStreamReader reads RTP packets of a single SSRC.
type rtpStreamReader interface {
	Read(b []byte) (int, error)
	Peek(b []byte) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// rtcpStreamReader reads RTCP packets of a single SSRC.
type rtcpStreamReader interface {
	Read(b []byte) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// rtpStreamWriter writes RTP packets.
type rtpStreamWriter interface {
	Write(b []byte) (int, error)
	WriteRTP(header *rtp.Header, payload []byte) (int, error)
}
