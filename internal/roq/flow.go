// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

import (
	"context"
	"io"
	"os"
	"sync"
	"time"

	"github.com/pion/transport/v5/deadline"
)

// SendMode selects how a Flow transmits packets.
type SendMode int

// Send modes.
const (
	// SendModeDatagram sends each packet in its own DATAGRAM.
	SendModeDatagram SendMode = iota
	// SendModeStream sends packets length-prefixed on one unidirectional stream per flow.
	SendModeStream
)

func (m SendMode) String() string {
	switch m {
	case SendModeDatagram:
		return "datagram"
	case SendModeStream:
		return "stream"
	default:
		return "invalid"
	}
}

// Flow sends and receives the RTP and RTCP packets of one flow identifier.
type Flow struct {
	id       uint64
	session  *Session
	accepted bool // guarded by session.mu

	ctx    context.Context //nolint:containedctx // canceled on close to unblock stream opening
	cancel context.CancelFunc

	rtp          chan []byte
	rtcp         chan []byte
	closed       chan struct{}
	closeOnce    sync.Once
	readDeadline *deadline.Deadline

	writeMu sync.Mutex
	mode    SendMode
	stream  SendStream
	writer  *StreamWriter
	buf     []byte
}

func newFlow(s *Session, id uint64) *Flow {
	ctx, cancel := context.WithCancel(s.ctx)

	return &Flow{
		id:           id,
		session:      s,
		ctx:          ctx,
		cancel:       cancel,
		rtp:          make(chan []byte, s.queueSize),
		rtcp:         make(chan []byte, s.queueSize),
		closed:       make(chan struct{}),
		readDeadline: deadline.New(),
	}
}

// ID returns the flow identifier.
func (f *Flow) ID() uint64 {
	return f.id
}

// SendMode returns the current send mode.
func (f *Flow) SendMode() SendMode {
	f.writeMu.Lock()
	defer f.writeMu.Unlock()

	return f.mode
}

// SetSendMode changes how subsequent packets are sent. Leaving stream mode closes the open stream.
func (f *Flow) SetSendMode(mode SendMode) error {
	if mode != SendModeDatagram && mode != SendModeStream {
		return ErrInvalidSendMode
	}
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	if f.mode == mode {
		return nil
	}
	f.mode = mode

	return f.closeStream()
}

// Write sends one RTP or RTCP packet using the current send mode.
func (f *Flow) Write(pkt []byte) (int, error) {
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	if f.isClosed() {
		return 0, ErrFlowClosed
	}

	if f.mode == SendModeStream {
		return f.writeStream(pkt)
	}

	buf, err := AppendDatagram(f.buf[:0], f.id, pkt)
	if err != nil {
		return 0, err
	}
	f.buf = buf
	if err := f.session.conn.SendDatagram(buf); err != nil {
		return 0, err
	}

	return len(pkt), nil
}

func (f *Flow) writeStream(pkt []byte) (int, error) {
	if len(pkt) == 0 {
		return 0, ErrEmptyPacket
	}
	if f.stream == nil {
		stream, err := f.session.conn.OpenUniStream(f.ctx)
		if err != nil {
			return 0, err
		}
		f.stream = stream
		f.writer = NewStreamWriter(stream, f.id)
	}
	if err := f.writer.WritePacket(pkt); err != nil {
		f.stream.CancelWrite(ErrorCodeInternalError)
		f.stream = nil
		f.writer = nil

		return 0, err
	}

	return len(pkt), nil
}

func (f *Flow) closeStream() error {
	if f.stream == nil {
		return nil
	}
	err := f.stream.Close()
	f.stream = nil
	f.writer = nil

	return err
}

// ReadRTP reads the next RTP packet into b. If b is too small, the packet is
// dropped and io.ErrShortBuffer is returned. It returns io.EOF after the flow closed.
func (f *Flow) ReadRTP(b []byte) (int, error) {
	return f.read(f.rtp, b)
}

// ReadRTCP reads the next RTCP packet into b. If b is too small, the packet is
// dropped and io.ErrShortBuffer is returned. It returns io.EOF after the flow closed.
func (f *Flow) ReadRTCP(b []byte) (int, error) {
	return f.read(f.rtcp, b)
}

// SetReadDeadline sets the deadline for ReadRTP and ReadRTCP. A zero value disables it.
func (f *Flow) SetReadDeadline(t time.Time) error {
	f.readDeadline.Set(t)

	return nil
}

func (f *Flow) read(queue chan []byte, b []byte) (int, error) {
	select {
	case <-f.closed:
		return 0, io.EOF
	default:
	}
	select {
	case pkt := <-queue:
		if len(pkt) > len(b) {
			return 0, io.ErrShortBuffer
		}

		return copy(b, pkt), nil
	case <-f.closed:
		return 0, io.EOF
	case <-f.readDeadline.Done():
		return 0, os.ErrDeadlineExceeded
	}
}

// Close closes the flow, stops its receive streams and ends its send stream.
// Packets arriving later for the same identifier are treated as an unknown flow.
func (f *Flow) Close() error {
	err := f.closeLocal()
	for _, stream := range f.session.removeFlow(f) {
		stream.CancelRead(ErrorCodeNoError)
	}

	return err
}

func (f *Flow) closeLocal() error {
	first := false
	f.closeOnce.Do(func() {
		first = true
		close(f.closed)
		f.cancel()
	})
	if !first {
		return nil
	}
	f.writeMu.Lock()
	defer f.writeMu.Unlock()

	return f.closeStream()
}

func (f *Flow) isClosed() bool {
	select {
	case <-f.closed:
		return true
	default:
		return false
	}
}

func (f *Flow) queueFor(pkt []byte) chan []byte {
	switch Classify(pkt) {
	case PacketTypeRTP:
		return f.rtp
	case PacketTypeRTCP:
		return f.rtcp
	default:
		return nil
	}
}

// deliverDatagram queues pkt without blocking and drops it if the queue is full.
func (f *Flow) deliverDatagram(pkt []byte) {
	queue := f.queueFor(pkt)
	if queue == nil || f.isClosed() {
		return
	}
	select {
	case queue <- pkt:
	default:
	}
}

// deliverStream queues pkt, blocking while the queue is full.
func (f *Flow) deliverStream(pkt []byte) error {
	queue := f.queueFor(pkt)
	if queue == nil {
		return ErrInvalidPacket
	}
	select {
	case queue <- pkt:
		return nil
	case <-f.closed:
		return ErrFlowClosed
	}
}
