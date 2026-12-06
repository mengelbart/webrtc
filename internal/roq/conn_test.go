// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

import (
	"context"
	"errors"
	"io"
	"sync"
)

var (
	errConnClosed   = errors.New("connection closed")
	errStreamReset  = errors.New("stream reset")
	errStopSending  = errors.New("stop sending")
	errSendDatagram = errors.New("datagram too large")
	errTestRead     = errors.New("read failed")
	errTestWrite    = errors.New("write failed")
)

// memConn is one endpoint of an in-memory Conn pair.
type memConn struct {
	peer      *memConn
	datagrams chan []byte
	streams   chan *memReceiveStream
	done      chan struct{}
	closeOnce sync.Once

	mu         sync.Mutex
	closeCode  ErrorCode
	closed     bool
	maxDgram   int
	received   []*memReceiveStream
	sentStream []*memSendStream
}

func newMemConnPair() (*memConn, *memConn) {
	newConn := func() *memConn {
		return &memConn{
			datagrams: make(chan []byte, 1024),
			streams:   make(chan *memReceiveStream, 16),
			done:      make(chan struct{}),
			maxDgram:  1200,
		}
	}
	a, b := newConn(), newConn()
	a.peer, b.peer = b, a

	return a, b
}

func (c *memConn) SendDatagram(b []byte) error {
	select {
	case <-c.done:
		return errConnClosed
	default:
	}
	if len(b) > c.maxDgram {
		return errSendDatagram
	}
	select {
	case c.peer.datagrams <- append([]byte(nil), b...):
	default:
	}

	return nil
}

func (c *memConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case d := <-c.datagrams:
		return d, nil
	case <-c.done:
		return nil, errConnClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *memConn) OpenUniStream(ctx context.Context) (SendStream, error) {
	reader, writer := io.Pipe()
	send := &memSendStream{w: writer}
	recv := &memReceiveStream{r: reader}
	c.mu.Lock()
	c.sentStream = append(c.sentStream, send)
	c.mu.Unlock()
	select {
	case c.peer.streams <- recv:
		return send, nil
	case <-c.done:
		return nil, errConnClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *memConn) AcceptUniStream(ctx context.Context) (ReceiveStream, error) {
	select {
	case s := <-c.streams:
		c.mu.Lock()
		c.received = append(c.received, s)
		c.mu.Unlock()

		return s, nil
	case <-c.done:
		return nil, errConnClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *memConn) CloseWithError(code ErrorCode, _ string) error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.closeCode = code
		c.mu.Unlock()
		close(c.done)
	})

	return nil
}

func (c *memConn) closeState() (bool, ErrorCode) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.closed, c.closeCode
}

func (c *memConn) receivedStreams() []*memReceiveStream {
	c.mu.Lock()
	defer c.mu.Unlock()

	return append([]*memReceiveStream(nil), c.received...)
}

// openRaw opens a stream to the peer and returns its raw writer.
func (c *memConn) openRaw() *io.PipeWriter {
	reader, writer := io.Pipe()
	c.peer.streams <- &memReceiveStream{r: reader}

	return writer
}

type memSendStream struct {
	w *io.PipeWriter

	mu        sync.Mutex
	closed    bool
	reset     bool
	resetCode ErrorCode
}

func (s *memSendStream) Write(b []byte) (int, error) {
	return s.w.Write(b)
}

func (s *memSendStream) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()

	return s.w.Close()
}

func (s *memSendStream) CancelWrite(code ErrorCode) {
	s.mu.Lock()
	s.reset = true
	s.resetCode = code
	s.mu.Unlock()
	_ = s.w.CloseWithError(errStreamReset)
}

func (s *memSendStream) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.closed
}

type memReceiveStream struct {
	r *io.PipeReader

	mu         sync.Mutex
	canceled   bool
	cancelCode ErrorCode
}

func (s *memReceiveStream) Read(b []byte) (int, error) {
	return s.r.Read(b)
}

func (s *memReceiveStream) CancelRead(code ErrorCode) {
	s.mu.Lock()
	if !s.canceled {
		s.canceled = true
		s.cancelCode = code
	}
	s.mu.Unlock()
	_ = s.r.CloseWithError(errStopSending)
}

func (s *memReceiveStream) cancelState() (bool, ErrorCode) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.canceled, s.cancelCode
}
