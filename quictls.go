// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"crypto/tls"
	"fmt"
	"slices"
)

// roqALPN is the default ALPN token, from draft-ietf-avtcore-rtp-over-quic-14.
const roqALPN = "roq-14"

// newQUICTLSConfig returns the TLS 1.3 configuration for a RoQ connection.
// role selects the TLS client or server side with the same meaning as for DTLS.
// alpn lists the accepted ALPN tokens in order of preference, an empty list selects roqALPN.
// The peer certificate must match one of remoteFingerprints unless skipFingerprintVerification is set.
func newQUICTLSConfig(
	certificate Certificate,
	role DTLSRole,
	alpn []string,
	remoteFingerprints []DTLSFingerprint,
	skipFingerprintVerification bool,
) (*tls.Config, error) {
	if certificate.x509Cert == nil || certificate.privateKey == nil {
		return nil, errQUICInvalidCertificate
	}
	if len(alpn) == 0 {
		alpn = []string{roqALPN}
	}
	alpn = slices.Clone(alpn)

	conf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{certificate.x509Cert.Raw},
			PrivateKey:  certificate.privateKey,
			Leaf:        certificate.x509Cert,
		}},
		NextProtos: alpn,
		// Resumed sessions skip certificate exchange, so every handshake must be full.
		SessionTicketsDisabled: true,
		// Peers use self-signed certificates authenticated by fingerprint in VerifyConnection.
		InsecureSkipVerify: true, //nolint:gosec
		VerifyConnection: func(state tls.ConnectionState) error {
			if !slices.Contains(alpn, state.NegotiatedProtocol) {
				return fmt.Errorf("%w: %q", errQUICALPNMismatch, state.NegotiatedProtocol)
			}
			if len(state.PeerCertificates) == 0 {
				return errNoRemoteCertificate
			}
			if skipFingerprintVerification {
				return nil
			}

			return validateCertificateFingerprint(state.PeerCertificates[0], remoteFingerprints)
		},
	}

	switch role {
	case DTLSRoleClient:
	case DTLSRoleServer:
		conf.ClientAuth = tls.RequireAnyClientCert
	default:
		return nil, fmt.Errorf("%w: %s", errQUICInvalidRole, role)
	}

	return conf, nil
}
