// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func BenchmarkAppendDatagram(b *testing.B) {
	pkt := testRTP(1, make([]byte, 1100)...)
	buf := make([]byte, 0, 1500)
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := AppendDatagram(buf[:0], 1000, pkt); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseDatagram(b *testing.B) {
	datagram, err := AppendDatagram(nil, 1000, testRTP(1, make([]byte, 1100)...))
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(datagram)))
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := ParseDatagram(datagram); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStreamReadPacket(b *testing.B) {
	const packets = 1000
	pkt := testRTP(1, make([]byte, 1100)...)
	var stream bytes.Buffer
	writer := NewStreamWriter(&stream, 1000)
	for range packets {
		if err := writer.WritePacket(pkt); err != nil {
			b.Fatal(err)
		}
	}
	encoded := stream.Bytes()
	buf := make([]byte, 1500)
	b.SetBytes(int64(len(encoded)))
	b.ReportAllocs()
	for b.Loop() {
		reader := NewStreamReader(bytes.NewReader(encoded), 0)
		for {
			if _, err := reader.ReadPacket(buf); err != nil {
				if !errors.Is(err, io.EOF) {
					b.Fatal(err)
				}

				break
			}
		}
	}
}
