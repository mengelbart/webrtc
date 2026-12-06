// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

import (
	"bufio"
	"errors"
	"io"
)

// DefaultMaxPacketSize is the default limit for packets read from a stream.
const DefaultMaxPacketSize = 1<<16 - 1

const streamReaderBufferSize = 4096

// AppendStreamPacket appends pkt with its varint length prefix to b (draft section 5.2.1).
func AppendStreamPacket(b []byte, pkt []byte) ([]byte, error) {
	if len(pkt) == 0 {
		return b, ErrEmptyPacket
	}
	b, err := AppendVarint(b, uint64(len(pkt)))
	if err != nil {
		return b, err
	}

	return append(b, pkt...), nil
}

// StreamWriter frames packets of a single flow onto a stream.
// The flow identifier is written together with the first packet.
// It is not safe for concurrent use.
type StreamWriter struct {
	w             io.Writer
	flowID        uint64
	headerWritten bool
	buf           []byte
	err           error
}

// NewStreamWriter returns a StreamWriter that writes packets of flowID to w.
func NewStreamWriter(w io.Writer, flowID uint64) *StreamWriter {
	return &StreamWriter{w: w, flowID: flowID}
}

// FlowID returns the flow identifier of the stream.
func (s *StreamWriter) FlowID() uint64 {
	return s.flowID
}

// WritePacket writes one length-prefixed packet using a single Write call on the underlying writer.
// A failed Write leaves the stream framing undefined, so all later calls return the same error.
func (s *StreamWriter) WritePacket(pkt []byte) error {
	if s.err != nil {
		return s.err
	}
	if len(pkt) == 0 {
		return ErrEmptyPacket
	}

	buf := s.buf[:0]
	if !s.headerWritten {
		var err error
		if buf, err = AppendVarint(buf, s.flowID); err != nil {
			return err
		}
	}
	buf, err := AppendStreamPacket(buf, pkt)
	if err != nil {
		return err
	}
	s.buf = buf

	if _, err = s.w.Write(buf); err != nil {
		s.err = err

		return err
	}
	s.headerWritten = true

	return nil
}

// StreamReader deframes packets from a RoQ stream.
// It reads ahead from the underlying reader and is not safe for concurrent use.
// Malformed input and read errors are sticky, except io.ErrShortBuffer from ReadPacket.
type StreamReader struct {
	r             *bufio.Reader
	maxPacketSize uint64
	flowID        uint64
	hasFlowID     bool
	err           error
}

// NewStreamReader returns a StreamReader on r that rejects packets larger than maxPacketSize.
// A maxPacketSize <= 0 selects DefaultMaxPacketSize.
func NewStreamReader(r io.Reader, maxPacketSize int) *StreamReader {
	if maxPacketSize <= 0 {
		maxPacketSize = DefaultMaxPacketSize
	}

	return &StreamReader{
		r:             bufio.NewReaderSize(r, streamReaderBufferSize),
		maxPacketSize: uint64(maxPacketSize),
	}
}

// FlowID reads the flow identifier at the start of the stream if not done yet and returns it.
// It returns io.EOF if the stream ends before any data.
func (s *StreamReader) FlowID() (uint64, error) {
	if s.hasFlowID {
		return s.flowID, nil
	}
	if s.err != nil {
		return 0, s.err
	}
	flowID, err := ReadVarint(s.r)
	if err != nil {
		s.err = err

		return 0, err
	}
	s.flowID = flowID
	s.hasFlowID = true

	return flowID, nil
}

// ReadPacket reads the next packet into b and returns its length.
// It returns io.EOF at a clean end of stream and io.ErrUnexpectedEOF if the stream ends inside a frame.
// If b is too small, the packet is discarded and io.ErrShortBuffer is returned.
func (s *StreamReader) ReadPacket(b []byte) (int, error) {
	size, err := s.nextLength()
	if err != nil {
		return 0, err
	}
	if size > len(b) {
		if _, err := s.r.Discard(size); err != nil {
			return 0, s.fail(err)
		}

		return 0, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(s.r, b[:size]); err != nil {
		return 0, s.fail(err)
	}

	return size, nil
}

// NextPacket reads the next packet into a newly allocated slice.
// It returns io.EOF at a clean end of stream and io.ErrUnexpectedEOF if the stream ends inside a frame.
func (s *StreamReader) NextPacket() ([]byte, error) {
	size, err := s.nextLength()
	if err != nil {
		return nil, err
	}
	pkt := make([]byte, size)
	if _, err := io.ReadFull(s.r, pkt); err != nil {
		return nil, s.fail(err)
	}

	return pkt, nil
}

func (s *StreamReader) nextLength() (int, error) {
	if _, err := s.FlowID(); err != nil {
		return 0, err
	}
	if s.err != nil {
		return 0, s.err
	}
	length, err := ReadVarint(s.r)
	if err != nil {
		s.err = err

		return 0, err
	}
	if length == 0 {
		s.err = ErrEmptyPacket

		return 0, s.err
	}
	if length > s.maxPacketSize {
		s.err = ErrPacketTooLarge

		return 0, s.err
	}

	return int(length), nil //nolint:gosec // bounded by maxPacketSize
}

func (s *StreamReader) fail(err error) error {
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	s.err = err

	return err
}
