// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
)

func writeStream(t *testing.T, flowID uint64, pkts ...[]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := NewStreamWriter(&buf, flowID)
	assert.Equal(t, flowID, writer.FlowID())
	for _, pkt := range pkts {
		assert.NoError(t, writer.WritePacket(pkt))
	}

	return buf.Bytes()
}

func TestStreamWriterEncoding(t *testing.T) {
	encoded := writeStream(t, 64, []byte{1, 2, 3}, bytes.Repeat([]byte{7}, 100))
	want := append([]byte{0x40, 0x40, 0x03, 1, 2, 3, 0x40, 100}, bytes.Repeat([]byte{7}, 100)...)
	assert.Equal(t, want, encoded)

	assert.Equal(t, []byte{0x02, 0x01, 0x09}, writeStream(t, 2, []byte{9}))
	assert.Empty(t, writeStream(t, 2))
}

func TestStreamWriterErrors(t *testing.T) {
	var buf bytes.Buffer
	writer := NewStreamWriter(&buf, 1)
	assert.ErrorIs(t, writer.WritePacket(nil), ErrEmptyPacket)
	assert.NoError(t, writer.WritePacket([]byte{1}))
	assert.Equal(t, []byte{1, 1, 1}, buf.Bytes())

	writer = NewStreamWriter(&buf, MaxVarint+1)
	assert.ErrorIs(t, writer.WritePacket([]byte{1}), ErrVarintTooLarge)

	failing := &failingWriter{err: errTestWrite}
	writer = NewStreamWriter(failing, 1)
	assert.ErrorIs(t, writer.WritePacket([]byte{1}), errTestWrite)
	failing.err = nil
	assert.ErrorIs(t, writer.WritePacket([]byte{1}), errTestWrite)
	assert.Equal(t, 1, failing.calls)
}

type failingWriter struct {
	err   error
	calls int
}

func (f *failingWriter) Write(b []byte) (int, error) {
	f.calls++
	if f.err != nil {
		return 0, f.err
	}

	return len(b), nil
}

func TestStreamRoundTrip(t *testing.T) {
	pkts := [][]byte{
		testRTP(1),
		testRTCP(),
		bytes.Repeat([]byte{0xab}, 63),
		bytes.Repeat([]byte{0xcd}, 64),
		bytes.Repeat([]byte{0xef}, 20000),
	}
	encoded := writeStream(t, 1234, pkts...)

	for _, test := range []struct {
		name string
		wrap func(io.Reader) io.Reader
	}{
		{"whole", func(r io.Reader) io.Reader { return r }},
		{"one byte", iotest.OneByteReader},
		{"half", iotest.HalfReader},
		{"data err", iotest.DataErrReader},
	} {
		t.Run(test.name+" ReadPacket", func(t *testing.T) {
			reader := NewStreamReader(test.wrap(bytes.NewReader(encoded)), 0)
			flowID, err := reader.FlowID()
			assert.NoError(t, err)
			assert.Equal(t, uint64(1234), flowID)
			buf := make([]byte, 30000)
			for _, pkt := range pkts {
				n, readErr := reader.ReadPacket(buf)
				assert.NoError(t, readErr)
				assert.Equal(t, pkt, buf[:n])
			}
			_, err = reader.ReadPacket(buf)
			assert.ErrorIs(t, err, io.EOF)
			_, err = reader.ReadPacket(buf)
			assert.ErrorIs(t, err, io.EOF)
		})
		t.Run(test.name+" NextPacket", func(t *testing.T) {
			reader := NewStreamReader(test.wrap(bytes.NewReader(encoded)), 0)
			for _, pkt := range pkts {
				got, err := reader.NextPacket()
				assert.NoError(t, err)
				assert.Equal(t, pkt, got)
			}
			_, err := reader.NextPacket()
			assert.ErrorIs(t, err, io.EOF)
			flowID, err := reader.FlowID()
			assert.NoError(t, err)
			assert.Equal(t, uint64(1234), flowID)
		})
	}
}

func TestStreamReaderShortBuffer(t *testing.T) {
	encoded := writeStream(t, 1, []byte{1, 2, 3, 4}, []byte{5})
	reader := NewStreamReader(iotest.OneByteReader(bytes.NewReader(encoded)), 0)
	buf := make([]byte, 2)
	_, err := reader.ReadPacket(buf)
	assert.ErrorIs(t, err, io.ErrShortBuffer)
	n, err := reader.ReadPacket(buf)
	assert.NoError(t, err)
	assert.Equal(t, []byte{5}, buf[:n])

	reader = NewStreamReader(bytes.NewReader(encoded[:4]), 0)
	_, err = reader.ReadPacket(buf)
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

func TestStreamReaderErrors(t *testing.T) {
	for _, test := range []struct {
		name    string
		input   io.Reader
		maxSize int
		err     error
	}{
		{"empty stream", bytes.NewReader(nil), 0, io.EOF},
		{"flow id only", bytes.NewReader([]byte{0x01}), 0, io.EOF},
		{"truncated flow id", bytes.NewReader([]byte{0x80, 0x00}), 0, io.ErrUnexpectedEOF},
		{"truncated length", bytes.NewReader([]byte{0x01, 0x40}), 0, io.ErrUnexpectedEOF},
		{"truncated packet", bytes.NewReader([]byte{0x01, 0x05, 1, 2}), 0, io.ErrUnexpectedEOF},
		{"zero length", bytes.NewReader([]byte{0x01, 0x00, 0x01, 0x01}), 0, ErrEmptyPacket},
		{"too large", bytes.NewReader([]byte{0x01, 0x05, 1, 2, 3, 4, 5}), 4, ErrPacketTooLarge},
		{"huge length", bytes.NewReader([]byte{0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}), 0, ErrPacketTooLarge},
		{"default limit", bytes.NewReader([]byte{0x01, 0x80, 0x01, 0x00, 0x00}), 0, ErrPacketTooLarge},
		{"read error", iotest.ErrReader(errTestRead), 0, errTestRead},
		{"read error in packet", io.MultiReader(bytes.NewReader([]byte{0x01, 0x05, 1}), iotest.ErrReader(errTestRead)), 0, errTestRead},
		{"timeout", iotest.TimeoutReader(bytes.NewReader([]byte{0x01, 0x05, 1, 2, 3, 4, 5, 6})), 0, iotest.ErrTimeout},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader := NewStreamReader(iotest.OneByteReader(test.input), test.maxSize)
			buf := make([]byte, 100)
			var err error
			for range 3 {
				if _, err = reader.ReadPacket(buf); err != nil {
					break
				}
			}
			assert.ErrorIs(t, err, test.err)
			_, err2 := reader.NextPacket()
			assert.ErrorIs(t, err2, test.err, "errors are sticky")
		})
	}
}

func TestStreamReaderMaxPacketSize(t *testing.T) {
	encoded := writeStream(t, 1, []byte{1, 2, 3, 4})
	reader := NewStreamReader(bytes.NewReader(encoded), 4)
	pkt, err := reader.NextPacket()
	assert.NoError(t, err)
	assert.Equal(t, []byte{1, 2, 3, 4}, pkt)

	reader = NewStreamReader(bytes.NewReader(encoded), 3)
	_, err = reader.NextPacket()
	assert.ErrorIs(t, err, ErrPacketTooLarge)
}
