// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

// DatagramOverhead returns the number of bytes the flow identifier adds to a DATAGRAM payload.
func DatagramOverhead(flowID uint64) int {
	return VarintLen(flowID)
}

// AppendDatagram appends a RoQ DATAGRAM payload carrying pkt on flowID to b (draft section 5.3).
func AppendDatagram(b []byte, flowID uint64, pkt []byte) ([]byte, error) {
	if len(pkt) == 0 {
		return b, ErrEmptyPacket
	}
	b, err := AppendVarint(b, flowID)
	if err != nil {
		return b, err
	}

	return append(b, pkt...), nil
}

// ParseDatagram splits a RoQ DATAGRAM payload into flow identifier and packet.
// The returned packet aliases b.
func ParseDatagram(b []byte) (uint64, []byte, error) {
	flowID, n, err := ParseVarint(b)
	if err != nil {
		return 0, nil, err
	}
	if n == len(b) {
		return 0, nil, ErrEmptyPacket
	}

	return flowID, b[n:], nil
}
