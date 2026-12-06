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

func TestVarintEncode(t *testing.T) {
	for _, test := range []struct {
		value   uint64
		encoded []byte
	}{
		{0, []byte{0x00}},
		{37, []byte{0x25}},
		{63, []byte{0x3f}},
		{64, []byte{0x40, 0x40}},
		{15293, []byte{0x7b, 0xbd}},
		{16383, []byte{0x7f, 0xff}},
		{16384, []byte{0x80, 0x00, 0x40, 0x00}},
		{494878333, []byte{0x9d, 0x7f, 0x3e, 0x7d}},
		{1<<30 - 1, []byte{0xbf, 0xff, 0xff, 0xff}},
		{1 << 30, []byte{0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00}},
		{151288809941952652, []byte{0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c}},
		{MaxVarint, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
	} {
		assert.Equal(t, len(test.encoded), VarintLen(test.value), "len %d", test.value)

		encoded, err := AppendVarint([]byte{0xaa}, test.value)
		assert.NoError(t, err)
		assert.Equal(t, append([]byte{0xaa}, test.encoded...), encoded, "encode %d", test.value)

		value, n, err := ParseVarint(append(test.encoded, 0xbb))
		assert.NoError(t, err)
		assert.Equal(t, test.value, value, "parse %x", test.encoded)
		assert.Equal(t, len(test.encoded), n)

		value, err = ReadVarint(bytes.NewReader(test.encoded))
		assert.NoError(t, err)
		assert.Equal(t, test.value, value, "read %x", test.encoded)
	}
}

func TestVarintTooLarge(t *testing.T) {
	assert.Equal(t, 0, VarintLen(MaxVarint+1))
	b, err := AppendVarint([]byte{1}, MaxVarint+1)
	assert.ErrorIs(t, err, ErrVarintTooLarge)
	assert.Equal(t, []byte{1}, b)
}

func TestVarintNonMinimal(t *testing.T) {
	for _, encoded := range [][]byte{
		{0x40, 0x25},
		{0x80, 0x00, 0x00, 0x25},
		{0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25},
	} {
		value, n, err := ParseVarint(encoded)
		assert.NoError(t, err)
		assert.Equal(t, uint64(37), value)
		assert.Equal(t, len(encoded), n)
	}
}

func TestParseVarintTruncated(t *testing.T) {
	for _, encoded := range [][]byte{
		nil,
		{0x40},
		{0x80, 0x00, 0x00},
		{0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	} {
		_, _, err := ParseVarint(encoded)
		assert.ErrorIs(t, err, ErrVarintTruncated, "%x", encoded)
	}
}

func TestReadVarintErrors(t *testing.T) {
	_, err := ReadVarint(bytes.NewReader(nil))
	assert.ErrorIs(t, err, io.EOF)

	_, err = ReadVarint(bytes.NewReader([]byte{0x80, 0x01}))
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)

	_, err = ReadVarint(byteReader{iotest.ErrReader(errTestRead)})
	assert.ErrorIs(t, err, errTestRead)

	_, err = ReadVarint(byteReader{io.MultiReader(bytes.NewReader([]byte{0x40}), iotest.ErrReader(errTestRead))})
	assert.ErrorIs(t, err, errTestRead)
}

type byteReader struct {
	r io.Reader
}

func (b byteReader) ReadByte() (byte, error) {
	var buf [1]byte
	if _, err := io.ReadFull(b.r, buf[:]); err != nil {
		return 0, err
	}

	return buf[0], nil
}
