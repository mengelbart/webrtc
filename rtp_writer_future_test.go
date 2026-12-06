// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"io"
	"testing"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/srtp/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newSWFStopClosed() *rtpWriterFuture {
	stop := make(chan struct{})
	close(stop)

	tr := &DTLSTransport{
		srtpReady: make(chan struct{}),
	}
	sender := &RTPSender{
		stopCalled: stop,
		transport:  tr,
	}

	return &rtpWriterFuture{
		ssrc:      1234,
		rtpSender: sender,
	}
}

func newSWFReadyButNoSessions() *rtpWriterFuture {
	tr := &DTLSTransport{
		srtpReady: make(chan struct{}),
	}
	close(tr.srtpReady)

	sender := &RTPSender{
		stopCalled: make(chan struct{}),
		transport:  tr,
	}

	return &rtpWriterFuture{
		ssrc:      5678,
		rtpSender: sender,
	}
}

func TestRTPWriterFuture_Errors_WhenStopCalled(t *testing.T) {
	swf := newSWFStopClosed()

	n, err := swf.WriteRTP(&rtp.Header{}, []byte("x"))
	assert.Zero(t, n)
	assert.ErrorIs(t, err, io.ErrClosedPipe)

	n, err = swf.Write([]byte("x"))
	assert.Zero(t, n)
	assert.ErrorIs(t, err, io.ErrClosedPipe)

	buf := make([]byte, 1)
	n, err = swf.Read(buf)
	assert.Zero(t, n)
	assert.ErrorIs(t, err, io.ErrClosedPipe)

	err = swf.SetReadDeadline(time.Now())
	assert.ErrorIs(t, err, io.ErrClosedPipe)
}

func TestRTPWriterFuture_Errors_WhenClosedFlagSet(t *testing.T) {
	tr := &DTLSTransport{srtpReady: make(chan struct{})}
	close(tr.srtpReady)

	sender := &RTPSender{
		stopCalled: make(chan struct{}),
		transport:  tr,
	}

	swf := &rtpWriterFuture{
		ssrc:      42,
		rtpSender: sender,
		closed:    true,
	}

	_, err := swf.WriteRTP(&rtp.Header{}, nil)
	assert.ErrorIs(t, err, io.ErrClosedPipe)

	_, err = swf.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.ErrClosedPipe)

	err = swf.SetReadDeadline(time.Now())
	assert.ErrorIs(t, err, io.ErrClosedPipe)

	_, err = swf.Write(nil)
	assert.ErrorIs(t, err, io.ErrClosedPipe)
}

func TestRTPWriterFuture_Errors_WhenSessionsUnavailable(t *testing.T) {
	swf := newSWFReadyButNoSessions()

	n, err := swf.WriteRTP(&rtp.Header{}, nil)
	assert.Zero(t, n)
	require.Error(t, err)

	n, err = swf.Write([]byte("data"))
	assert.Zero(t, n)
	require.Error(t, err)

	n, err = swf.Read(make([]byte, 1))
	assert.Zero(t, n)
	require.Error(t, err)

	err = swf.SetReadDeadline(time.Now())
	require.Error(t, err)
}

func TestRTPWriterFuture_Close_AlreadyClosed(t *testing.T) {
	s := &rtpWriterFuture{
		closed: true,
	}
	s.streams.Store(&rtpWriterStreams{rtcpReadStream: &srtp.ReadStreamSRTCP{}})

	err := s.Close()
	assert.NoError(t, err, "Close on an already-closed rtpWriterFuture should return nil")
}
