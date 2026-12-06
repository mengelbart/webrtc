// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package webrtc

// QUICParameters holds information relating to the QUIC configuration of RTP over QUIC.
// Role has the same meaning as for DTLS: DTLSRoleClient runs the QUIC client side.
type QUICParameters struct {
	Role         DTLSRole          `json:"role"`
	Fingerprints []DTLSFingerprint `json:"fingerprints"`
}
