// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/rtp"
)

// rtpWriterFuture blocks Read/Write calls until
// the RTP transport is ready.
type rtpWriterFuture struct {
	ssrc      SSRC
	rtpSender *RTPSender
	streams   atomic.Pointer[rtpWriterStreams]
	mu        sync.Mutex
	closed    bool
}

type rtpWriterStreams struct {
	rtcpReadStream rtcpStreamReader
	rtpWriteStream rtpStreamWriter
}

func (s *rtpWriterFuture) init(returnWhenNotReady bool) error { //nolint:cyclop
	transport := s.rtpSender.transport

	// Sending needs the transport, which otherwise starts only when a negotiation
	// brings media, and never on the ORTC path.
	if err := transport.want(); err != nil {
		return err
	}
	if returnWhenNotReady {
		select {
		case <-s.rtpSender.stopCalled:
			return io.ErrClosedPipe
		case <-transport.ready():
		default:
			return nil
		}
	} else {
		select {
		case <-s.rtpSender.stopCalled:
			return io.ErrClosedPipe
		case <-transport.ready():
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return io.ErrClosedPipe
	}

	rtcpReadStream, err := transport.openRTCPReadStream(s.ssrc)
	if err != nil {
		return err
	}

	rtpWriteStream, err := transport.openRTPWriteStream()
	if err != nil {
		return err
	}

	s.streams.Store(&rtpWriterStreams{rtcpReadStream: rtcpReadStream, rtpWriteStream: rtpWriteStream})

	return nil
}

func (s *rtpWriterFuture) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}
	s.closed = true

	if streams := s.streams.Load(); streams != nil {
		return streams.rtcpReadStream.Close()
	}

	return nil
}

func (s *rtpWriterFuture) Read(b []byte) (n int, err error) {
	if streams := s.streams.Load(); streams != nil {
		return streams.rtcpReadStream.Read(b)
	}

	if err := s.init(false); err != nil || s.streams.Load() == nil {
		return 0, err
	}

	return s.Read(b)
}

func (s *rtpWriterFuture) SetReadDeadline(t time.Time) error {
	if streams := s.streams.Load(); streams != nil {
		return streams.rtcpReadStream.SetReadDeadline(t)
	}

	if err := s.init(false); err != nil || s.streams.Load() == nil {
		return err
	}

	return s.SetReadDeadline(t)
}

func (s *rtpWriterFuture) WriteRTP(header *rtp.Header, payload []byte) (int, error) {
	if streams := s.streams.Load(); streams != nil {
		return streams.rtpWriteStream.WriteRTP(header, payload)
	}

	if err := s.init(true); err != nil || s.streams.Load() == nil {
		return 0, err
	}

	return s.WriteRTP(header, payload)
}

func (s *rtpWriterFuture) Write(b []byte) (int, error) {
	if streams := s.streams.Load(); streams != nil {
		return streams.rtpWriteStream.Write(b)
	}

	if err := s.init(true); err != nil || s.streams.Load() == nil {
		return 0, err
	}

	return s.Write(b)
}
