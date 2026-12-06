// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func FuzzParseVarint(f *testing.F) {
	for _, seed := range [][]byte{
		{},
		{0x25},
		{0x40, 0x25},
		{0x7b, 0xbd},
		{0x9d, 0x7f, 0x3e, 0x7d},
		{0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		{0xc0},
		{0x80, 0x00},
		{0x40},
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		value, n, err := ParseVarint(data)
		readValue, readErr := ReadVarint(bytes.NewReader(data))
		if err != nil {
			require.ErrorIs(t, err, ErrVarintTruncated)
			require.Error(t, readErr)

			return
		}
		require.NoError(t, readErr)
		require.Equal(t, value, readValue)
		require.LessOrEqual(t, value, MaxVarint)
		require.Contains(t, []int{1, 2, 4, 8}, n)
		require.LessOrEqual(t, VarintLen(value), n)

		encoded, err := AppendVarint(nil, value)
		require.NoError(t, err)
		reparsed, m, err := ParseVarint(encoded)
		require.NoError(t, err)
		require.Equal(t, value, reparsed)
		require.Equal(t, len(encoded), m)
		if VarintLen(value) == n {
			require.Equal(t, data[:n], encoded)
		}
	})
}

func FuzzParseDatagram(f *testing.F) {
	for _, seed := range [][]byte{
		{},
		{0x00},
		{0x40},
		{0x40, 0x01},
		{0x40, 0x01, 0x80},
		append([]byte{0x05}, testRTP(1)...),
		append([]byte{0x80, 0x01, 0x00, 0x00}, testRTCP()...),
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01},
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		flowID, pkt, err := ParseDatagram(data)
		if err != nil {
			require.True(t, errors.Is(err, ErrVarintTruncated) || errors.Is(err, ErrEmptyPacket), "%v", err)

			return
		}
		require.NotEmpty(t, pkt)
		require.LessOrEqual(t, flowID, MaxVarint)
		_ = Classify(pkt)

		encoded, err := AppendDatagram(nil, flowID, pkt)
		require.NoError(t, err)
		reFlowID, rePkt, err := ParseDatagram(encoded)
		require.NoError(t, err)
		require.Equal(t, flowID, reFlowID)
		require.Equal(t, pkt, rePkt)
		require.Equal(t, data[len(data)-len(pkt):], rePkt)
	})
}

func FuzzStreamReader(f *testing.F) {
	for _, seed := range [][]byte{
		{},
		{0x01},
		{0x01, 0x00},
		{0x01, 0x03, 1, 2, 3, 0x01, 9},
		{0x01, 0x03, 1, 2},
		{0x40, 0x01, 0x40, 0x04, 1, 2, 3, 4},
		{0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		{0x01, 0xbf, 0xff, 0xff, 0xff},
		{0x80, 0x00},
		{0x01, 0x40},
		append([]byte{0x01, 0x40, 0x40}, make([]byte, 64)...),
	} {
		f.Add(seed, uint8(0), uint16(0))
		f.Add(seed, uint8(1), uint16(3))
		f.Add(seed, uint8(2), uint16(64))
	}

	f.Fuzz(func(t *testing.T, data []byte, mode uint8, maxSize uint16) {
		var reader io.Reader = bytes.NewReader(data)
		switch mode % 3 {
		case 1:
			reader = iotest.OneByteReader(reader)
		case 2:
			reader = iotest.HalfReader(reader)
		}
		streamReader := NewStreamReader(reader, int(maxSize))
		pkts := fuzzDeframe(t, streamReader, NewStreamReader(bytes.NewReader(data), int(maxSize)), data, int(maxSize))

		flowID, err := streamReader.FlowID()
		if err != nil {
			assert.Empty(t, pkts)

			return
		}
		fuzzReframe(t, flowID, pkts, int(maxSize))
	})
}

// fuzzDeframe reads all packets with NextPacket and checks ReadPacket on reference agrees.
func fuzzDeframe(t *testing.T, streamReader, reference *StreamReader, data []byte, maxSize int) [][]byte {
	t.Helper()
	limit := maxSize
	if limit == 0 {
		limit = DefaultMaxPacketSize
	}
	buf := make([]byte, 32)
	var pkts [][]byte
	consumed := 0
	for {
		pkt, err := streamReader.NextPacket()
		refN, refErr := reference.ReadPacket(buf)
		if err != nil {
			require.True(t,
				errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
					errors.Is(err, ErrEmptyPacket) || errors.Is(err, ErrPacketTooLarge),
				"unexpected error %v", err)
			require.ErrorIs(t, refErr, err)

			return pkts
		}
		require.NotEmpty(t, pkt)
		require.LessOrEqual(t, len(pkt), limit)
		consumed += VarintLen(uint64(len(pkt))) + len(pkt)
		require.LessOrEqual(t, consumed, len(data))
		if len(pkt) > len(buf) {
			require.ErrorIs(t, refErr, io.ErrShortBuffer)
		} else {
			require.NoError(t, refErr)
			require.Equal(t, pkt, buf[:refN])
		}
		pkts = append(pkts, pkt)
	}
}

// fuzzReframe writes pkts with a StreamWriter and checks they deframe unchanged.
func fuzzReframe(t *testing.T, flowID uint64, pkts [][]byte, maxSize int) {
	t.Helper()
	var out bytes.Buffer
	writer := NewStreamWriter(&out, flowID)
	for _, pkt := range pkts {
		require.NoError(t, writer.WritePacket(pkt))
	}
	roundTrip := NewStreamReader(&out, maxSize)
	for _, pkt := range pkts {
		got, err := roundTrip.NextPacket()
		require.NoError(t, err)
		require.Equal(t, pkt, got)
	}
	_, err := roundTrip.NextPacket()
	require.ErrorIs(t, err, io.EOF)
}
