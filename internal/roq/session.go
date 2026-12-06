// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync"
)

// DefaultReceiveQueueSize is the default number of packets queued per flow and packet type.
const DefaultReceiveQueueSize = 128

// SessionConfig configures a Session.
type SessionConfig struct {
	// MaxPacketSize limits the size of packets read from streams. Zero selects DefaultMaxPacketSize.
	MaxPacketSize int
	// ReceiveQueueSize is the number of packets queued per flow for RTP and for RTCP.
	// Zero selects DefaultReceiveQueueSize.
	ReceiveQueueSize int
	// MaxPendingFlows limits flows with unknown identifiers that wait for AcceptFlow or NewFlow.
	// Zero rejects unknown flow identifiers: their DATAGRAMs are dropped and their
	// streams are stopped with ErrorCodeUnknownFlowID.
	MaxPendingFlows int
}

// Session demultiplexes RoQ DATAGRAMs and streams of a Conn into flows.
type Session struct {
	conn          Conn
	maxPacketSize int
	queueSize     int
	maxPending    int

	ctx    context.Context //nolint:containedctx // canceled on close to unblock Conn calls
	cancel context.CancelFunc

	mu            sync.Mutex
	flows         map[uint64]*Flow
	pending       []*Flow
	pendingNotify chan struct{}
	streams       map[*receiveStream]struct{}
	closed        bool
	err           error

	wg sync.WaitGroup
}

type receiveStream struct {
	stream ReceiveStream
	flow   *Flow
}

// NewSession starts demultiplexing conn. Packets for flow identifiers that are not
// opened with NewFlow are handled according to config.MaxPendingFlows.
func NewSession(conn Conn, config SessionConfig) *Session {
	if config.MaxPacketSize <= 0 {
		config.MaxPacketSize = DefaultMaxPacketSize
	}
	if config.ReceiveQueueSize <= 0 {
		config.ReceiveQueueSize = DefaultReceiveQueueSize
	}
	ctx, cancel := context.WithCancel(context.Background())
	session := &Session{
		conn:          conn,
		maxPacketSize: config.MaxPacketSize,
		queueSize:     config.ReceiveQueueSize,
		maxPending:    max(config.MaxPendingFlows, 0),
		ctx:           ctx,
		cancel:        cancel,
		flows:         map[uint64]*Flow{},
		pendingNotify: make(chan struct{}, 1),
		streams:       map[*receiveStream]struct{}{},
	}
	session.wg.Add(2)
	go session.datagramLoop()
	go session.streamLoop()

	return session
}

// NewFlow opens the flow with identifier id. If packets for id are pending, the
// pending flow is returned and no longer offered by AcceptFlow.
func (s *Session) NewFlow(id uint64) (*Flow, error) {
	if id > MaxVarint {
		return nil, ErrVarintTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrSessionClosed
	}
	if flow, ok := s.flows[id]; ok {
		if flow.accepted {
			return nil, ErrFlowExists
		}
		flow.accepted = true
		s.pending = slices.DeleteFunc(s.pending, func(f *Flow) bool { return f == flow })

		return flow, nil
	}
	flow := newFlow(s, id)
	flow.accepted = true
	s.flows[id] = flow

	return flow, nil
}

// AcceptFlow returns the next flow that was created by an unknown incoming flow identifier.
func (s *Session) AcceptFlow(ctx context.Context) (*Flow, error) {
	for {
		s.mu.Lock()
		if len(s.pending) > 0 {
			flow := s.pending[0]
			s.pending = s.pending[1:]
			flow.accepted = true
			if len(s.pending) > 0 {
				s.notifyPending()
			}
			s.mu.Unlock()

			return flow, nil
		}
		if s.closed {
			err := s.err
			s.mu.Unlock()

			return nil, err
		}
		s.mu.Unlock()

		select {
		case <-s.pendingNotify:
		case <-s.ctx.Done():
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Close closes all flows and the connection with ErrorCodeNoError.
func (s *Session) Close() error {
	return s.CloseWithError(ErrorCodeNoError, "")
}

// CloseWithError closes all flows and the connection with code and reason.
// It waits for all receive goroutines to finish.
func (s *Session) CloseWithError(code ErrorCode, reason string) error {
	var err error
	if s.shutdown(ErrSessionClosed) {
		err = s.conn.CloseWithError(code, reason)
	}
	s.wg.Wait()

	return err
}

// Err returns the reason the session closed, or nil while it is open.
func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.err
}

func (s *Session) notifyPending() {
	select {
	case s.pendingNotify <- struct{}{}:
	default:
	}
}

// shutdown closes the session state and reports whether this call closed it.
func (s *Session) shutdown(cause error) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()

		return false
	}
	s.closed = true
	s.err = cause
	flows := make([]*Flow, 0, len(s.flows))
	for _, flow := range s.flows {
		flows = append(flows, flow)
	}
	streams := make([]*receiveStream, 0, len(s.streams))
	for rs := range s.streams {
		streams = append(streams, rs)
	}
	s.flows = map[uint64]*Flow{}
	s.pending = nil
	s.mu.Unlock()

	s.cancel()
	for _, flow := range flows {
		_ = flow.closeLocal()
	}
	for _, rs := range streams {
		rs.stream.CancelRead(ErrorCodeNoError)
	}

	return true
}

func (s *Session) fail(err error) {
	if s.shutdown(err) {
		_ = s.conn.CloseWithError(ErrorCodeInternalError, err.Error())
	}
}

// incomingFlow returns the flow for id, creating a pending flow if allowed, or nil.
func (s *Session) incomingFlow(id uint64) *Flow {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if flow, ok := s.flows[id]; ok {
		return flow
	}
	if len(s.pending) >= s.maxPending {
		return nil
	}
	flow := newFlow(s, id)
	s.flows[id] = flow
	s.pending = append(s.pending, flow)
	s.notifyPending()

	return flow
}

func (s *Session) removeFlow(flow *Flow) []ReceiveStream {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flows[flow.id] == flow {
		delete(s.flows, flow.id)
	}
	var streams []ReceiveStream
	for rs := range s.streams {
		if rs.flow == flow {
			streams = append(streams, rs.stream)
		}
	}

	return streams
}

func (s *Session) datagramLoop() {
	defer s.wg.Done()
	for {
		datagram, err := s.conn.ReceiveDatagram(s.ctx)
		if err != nil {
			s.fail(err)

			return
		}
		flowID, pkt, err := ParseDatagram(datagram)
		if err != nil {
			continue
		}
		if flow := s.incomingFlow(flowID); flow != nil {
			flow.deliverDatagram(pkt)
		}
	}
}

func (s *Session) streamLoop() {
	defer s.wg.Done()
	for {
		stream, err := s.conn.AcceptUniStream(s.ctx)
		if err != nil {
			s.fail(err)

			return
		}
		rs := &receiveStream{stream: stream}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			stream.CancelRead(ErrorCodeNoError)

			return
		}
		s.streams[rs] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		go s.readStream(rs)
	}
}

func (s *Session) readStream(rs *receiveStream) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.streams, rs)
		s.mu.Unlock()
	}()

	reader := NewStreamReader(rs.stream, s.maxPacketSize)
	flow := s.attachStream(rs, reader)
	if flow == nil {
		return
	}

	for {
		pkt, err := reader.NextPacket()
		if err != nil {
			if errors.Is(err, ErrEmptyPacket) || errors.Is(err, ErrPacketTooLarge) {
				rs.stream.CancelRead(ErrorCodePacketError)
			}

			return
		}
		if err := flow.deliverStream(pkt); err != nil {
			if errors.Is(err, ErrInvalidPacket) {
				rs.stream.CancelRead(ErrorCodePacketError)
			}

			return
		}
	}
}

// attachStream reads the flow identifier of rs and binds rs to its flow. It returns nil if rs is not read further.
func (s *Session) attachStream(rs *receiveStream, reader *StreamReader) *Flow {
	flowID, err := reader.FlowID()
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			rs.stream.CancelRead(ErrorCodePacketError)
		}

		return nil
	}
	flow := s.incomingFlow(flowID)
	if flow == nil {
		rs.stream.CancelRead(ErrorCodeUnknownFlowID)

		return nil
	}
	s.mu.Lock()
	rs.flow = flow
	s.mu.Unlock()
	if flow.isClosed() {
		rs.stream.CancelRead(ErrorCodeNoError)

		return nil
	}

	return flow
}
