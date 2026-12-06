// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func testRTP(seq byte, payload ...byte) []byte {
	return append([]byte{0x80, 0x60, 0x00, seq, 0, 0, 0, 1, 0xde, 0xad, 0xbe, 0xef}, payload...)
}

func testRTCP() []byte {
	return []byte{0x81, 0xc9, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef}
}

func TestDatagram(t *testing.T) {
	for _, test := range []struct {
		name    string
		flowID  uint64
		pkt     []byte
		encoded []byte
	}{
		{"flow 0", 0, []byte{1, 2, 3}, []byte{0x00, 1, 2, 3}},
		{"flow 63", 63, []byte{9}, []byte{0x3f, 9}},
		{"two byte flow", 64, []byte{9}, []byte{0x40, 0x40, 9}},
		{"four byte flow", 1 << 20, []byte{9}, []byte{0x80, 0x10, 0x00, 0x00, 9}},
		{"max flow", MaxVarint, []byte{9}, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 9}},
		{"rtp", 5, testRTP(1), append([]byte{0x05}, testRTP(1)...)},
	} {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, len(test.encoded)-len(test.pkt), DatagramOverhead(test.flowID))

			encoded, err := AppendDatagram(nil, test.flowID, test.pkt)
			assert.NoError(t, err)
			assert.Equal(t, test.encoded, encoded)

			flowID, pkt, err := ParseDatagram(test.encoded)
			assert.NoError(t, err)
			assert.Equal(t, test.flowID, flowID)
			assert.Equal(t, test.pkt, pkt)
		})
	}
}

func TestDatagramErrors(t *testing.T) {
	_, err := AppendDatagram(nil, 1, nil)
	assert.ErrorIs(t, err, ErrEmptyPacket)

	_, err = AppendDatagram(nil, MaxVarint+1, []byte{1})
	assert.ErrorIs(t, err, ErrVarintTooLarge)

	for _, test := range []struct {
		name    string
		encoded []byte
		err     error
	}{
		{"empty", nil, ErrVarintTruncated},
		{"truncated flow id", []byte{0x40}, ErrVarintTruncated},
		{"flow id only", []byte{0x05}, ErrEmptyPacket},
		{"long flow id only", []byte{0x80, 0, 0, 5}, ErrEmptyPacket},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, _, err := ParseDatagram(test.encoded)
			assert.ErrorIs(t, err, test.err)
		})
	}
}

func TestClassify(t *testing.T) {
	for _, test := range []struct {
		name string
		pkt  []byte
		want PacketType
	}{
		{"nil", nil, PacketTypeInvalid},
		{"one byte", []byte{0x80}, PacketTypeInvalid},
		{"rtp", testRTP(1), PacketTypeRTP},
		{"rtp marker", append([]byte{0x80, 0xe0}, testRTP(1)[2:]...), PacketTypeRTP},
		{"rtp short", testRTP(1)[:11], PacketTypeInvalid},
		{"rtcp rr", testRTCP(), PacketTypeRTCP},
		{"rtcp low", []byte{0x80, 192, 0, 0}, PacketTypeRTCP},
		{"rtcp high", []byte{0x80, 223, 0, 0}, PacketTypeRTCP},
		{"rtcp short", []byte{0x80, 0xc8, 0}, PacketTypeInvalid},
		{"pt 224 is rtp", append([]byte{0x80, 224}, testRTP(1)[2:]...), PacketTypeRTP},
		{"pt 191 is rtp", append([]byte{0x80, 191}, testRTP(1)[2:]...), PacketTypeRTP},
		{"version 0", append([]byte{0x00}, testRTP(1)[1:]...), PacketTypeInvalid},
		{"version 1", []byte{0x40, 0xc8, 0, 0}, PacketTypeInvalid},
		{"version 3", append([]byte{0xc0}, testRTP(1)[1:]...), PacketTypeInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, Classify(test.pkt))
		})
	}
	assert.Equal(t, "RTP", PacketTypeRTP.String())
	assert.Equal(t, "RTCP", PacketTypeRTCP.String())
	assert.Equal(t, "invalid", PacketTypeInvalid.String())
}

func TestErrorCodeString(t *testing.T) {
	assert.Equal(t, "ROQ_NO_ERROR", ErrorCodeNoError.String())
	assert.Equal(t, "ROQ_UNKNOWN_FLOW_ID", ErrorCodeUnknownFlowID.String())
	assert.Equal(t, "ROQ_EXPECTATION_UNMET", ErrorCodeExpectationUnmet.String())
	assert.Equal(t, "ROQ_ERROR(0x42)", ErrorCode(0x42).String())
}
