// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

import (
	"encoding/binary"
	"errors"
	"io"
)

// MaxVarint is the largest value representable as a QUIC variable-length integer.
const MaxVarint uint64 = 1<<62 - 1

// VarintLen returns the minimal encoded length of v, or 0 if v exceeds MaxVarint.
func VarintLen(v uint64) int {
	switch {
	case v <= 0x3f:
		return 1
	case v <= 0x3fff:
		return 2
	case v <= 0x3fffffff:
		return 4
	case v <= MaxVarint:
		return 8
	default:
		return 0
	}
}

// AppendVarint appends the minimal encoding of v to b (RFC 9000, section 16).
func AppendVarint(b []byte, v uint64) ([]byte, error) {
	n := VarintLen(v)
	if n == 0 {
		return b, ErrVarintTooLarge
	}
	prefix := [...]byte{1: 0x00, 2: 0x40, 4: 0x80, 8: 0xc0}
	var enc [8]byte
	binary.BigEndian.PutUint64(enc[:], v)
	enc[8-n] |= prefix[n]

	return append(b, enc[8-n:]...), nil
}

// ParseVarint decodes a varint from the start of b and returns it with the number of bytes consumed.
// Non-minimal encodings are accepted.
func ParseVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, ErrVarintTruncated
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, ErrVarintTruncated
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}

	return v, n, nil
}

// ReadVarint reads a varint from r. It returns io.EOF only if r is exhausted before the first byte.
func ReadVarint(r io.ByteReader) (uint64, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	n := 1 << (first >> 6)
	value := uint64(first & 0x3f)
	for i := 1; i < n; i++ {
		next, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.ErrUnexpectedEOF
			}

			return 0, err
		}
		value = value<<8 | uint64(next)
	}

	return value, nil
}
