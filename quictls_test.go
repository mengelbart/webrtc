// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/pion/transport/v5/test"
	"github.com/stretchr/testify/require"
)

func newQUICTLSTestCertificate(t *testing.T) (Certificate, []DTLSFingerprint) {
	t.Helper()

	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert, err := GenerateCertificate(sk)
	require.NoError(t, err)
	fingerprints, err := cert.GetFingerprints()
	require.NoError(t, err)

	return *cert, fingerprints
}

type quicTLSHandshakeResult struct {
	state tls.ConnectionState
	err   error
}

// quicTLSHandshake runs a TLS handshake over loopback TCP and returns the client and server results.
func quicTLSHandshake(t *testing.T, clientConf, serverConf *tls.Config) (quicTLSHandshakeResult, quicTLSHandshakeResult) {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()

	run := func(conn *tls.Conn, res chan<- quicTLSHandshakeResult) {
		hsErr := conn.HandshakeContext(t.Context())
		res <- quicTLSHandshakeResult{state: conn.ConnectionState(), err: hsErr}
		_ = conn.Close()
	}

	clientRes := make(chan quicTLSHandshakeResult, 1)
	serverRes := make(chan quicTLSHandshakeResult, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverRes <- quicTLSHandshakeResult{err: acceptErr}

			return
		}
		run(tls.Server(conn, serverConf), serverRes)
	}()

	clientConn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", listener.Addr().String())
	require.NoError(t, err)
	go run(tls.Client(clientConn, clientConf), clientRes)

	return <-clientRes, <-serverRes
}

func TestQUICTLSConfigHandshake(t *testing.T) {
	lim := test.TimeOut(10 * time.Second)
	defer lim.Stop()

	clientCert, clientFingerprints := newQUICTLSTestCertificate(t)
	serverCert, serverFingerprints := newQUICTLSTestCertificate(t)
	_, otherFingerprints := newQUICTLSTestCertificate(t)

	for _, tc := range []struct {
		name                     string
		clientExpectsFingerprint []DTLSFingerprint
		serverExpectsFingerprint []DTLSFingerprint
		skipVerification         bool
		clientErr                error
		serverErr                error
	}{
		{
			name:                     "Match",
			clientExpectsFingerprint: serverFingerprints,
			serverExpectsFingerprint: clientFingerprints,
		},
		{
			name:                     "ServerFingerprintMismatch",
			clientExpectsFingerprint: otherFingerprints,
			serverExpectsFingerprint: clientFingerprints,
			clientErr:                errNoMatchingCertificateFingerprint,
		},
		{
			name:                     "ClientFingerprintMismatch",
			clientExpectsFingerprint: serverFingerprints,
			serverExpectsFingerprint: otherFingerprints,
			serverErr:                errNoMatchingCertificateFingerprint,
		},
		{
			name:                     "SkipVerification",
			clientExpectsFingerprint: otherFingerprints,
			serverExpectsFingerprint: otherFingerprints,
			skipVerification:         true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConf, err := newQUICTLSConfig(clientCert, DTLSRoleClient, nil, tc.clientExpectsFingerprint, tc.skipVerification)
			require.NoError(t, err)
			serverConf, err := newQUICTLSConfig(serverCert, DTLSRoleServer, nil, tc.serverExpectsFingerprint, tc.skipVerification)
			require.NoError(t, err)

			client, server := quicTLSHandshake(t, clientConf, serverConf)

			// In TLS 1.3 the client completes its handshake before the server verifies it.
			if tc.clientErr != nil {
				require.ErrorIs(t, client.err, tc.clientErr)
				require.Error(t, server.err)

				return
			}
			if tc.serverErr != nil {
				require.ErrorIs(t, server.err, tc.serverErr)

				return
			}

			require.NoError(t, client.err)
			require.NoError(t, server.err)
			for _, res := range []quicTLSHandshakeResult{client, server} {
				require.Equal(t, uint16(tls.VersionTLS13), res.state.Version)
				require.Equal(t, roqALPN, res.state.NegotiatedProtocol)
			}
			require.Equal(t, serverCert.x509Cert.Raw, client.state.PeerCertificates[0].Raw)
			require.Equal(t, clientCert.x509Cert.Raw, server.state.PeerCertificates[0].Raw)
		})
	}
}

func TestQUICTLSConfigALPNMismatch(t *testing.T) {
	lim := test.TimeOut(10 * time.Second)
	defer lim.Stop()

	clientCert, clientFingerprints := newQUICTLSTestCertificate(t)
	serverCert, serverFingerprints := newQUICTLSTestCertificate(t)

	t.Run("ServerOtherALPN", func(t *testing.T) {
		clientConf, err := newQUICTLSConfig(clientCert, DTLSRoleClient, nil, serverFingerprints, false)
		require.NoError(t, err)
		serverConf, err := newQUICTLSConfig(serverCert, DTLSRoleServer, nil, clientFingerprints, false)
		require.NoError(t, err)
		serverConf.NextProtos = []string{"h3"}

		client, server := quicTLSHandshake(t, clientConf, serverConf)
		require.Error(t, client.err)
		require.Error(t, server.err)
	})

	t.Run("ClientWithoutALPN", func(t *testing.T) {
		clientConf, err := newQUICTLSConfig(clientCert, DTLSRoleClient, nil, serverFingerprints, false)
		require.NoError(t, err)
		clientConf.NextProtos = nil
		clientConf.VerifyConnection = nil
		serverConf, err := newQUICTLSConfig(serverCert, DTLSRoleServer, nil, clientFingerprints, false)
		require.NoError(t, err)

		_, server := quicTLSHandshake(t, clientConf, serverConf)
		require.ErrorIs(t, server.err, errQUICALPNMismatch)
	})
}

func TestQUICTLSConfigRejectsTLS12(t *testing.T) {
	lim := test.TimeOut(10 * time.Second)
	defer lim.Stop()

	clientCert, clientFingerprints := newQUICTLSTestCertificate(t)
	serverCert, serverFingerprints := newQUICTLSTestCertificate(t)

	clientConf, err := newQUICTLSConfig(clientCert, DTLSRoleClient, nil, serverFingerprints, false)
	require.NoError(t, err)
	clientConf.MinVersion = tls.VersionTLS12
	clientConf.MaxVersion = tls.VersionTLS12
	serverConf, err := newQUICTLSConfig(serverCert, DTLSRoleServer, nil, clientFingerprints, false)
	require.NoError(t, err)

	client, server := quicTLSHandshake(t, clientConf, serverConf)
	require.Error(t, client.err)
	require.Error(t, server.err)
}

func TestQUICTLSConfigInvalidParameters(t *testing.T) {
	cert, fingerprints := newQUICTLSTestCertificate(t)

	for _, role := range []DTLSRole{DTLSRoleUnknown, DTLSRoleAuto} {
		_, err := newQUICTLSConfig(cert, role, nil, fingerprints, false)
		require.ErrorIs(t, err, errQUICInvalidRole)
	}

	_, err := newQUICTLSConfig(Certificate{}, DTLSRoleClient, nil, fingerprints, false)
	require.ErrorIs(t, err, errQUICInvalidCertificate)

	serverConf, err := newQUICTLSConfig(cert, DTLSRoleServer, nil, fingerprints, false)
	require.NoError(t, err)
	require.Equal(t, tls.RequireAnyClientCert, serverConf.ClientAuth)
	require.True(t, serverConf.SessionTicketsDisabled)
}

func TestQUICTLSConfigCustomALPN(t *testing.T) {
	lim := test.TimeOut(10 * time.Second)
	defer lim.Stop()

	clientCert, clientFingerprints := newQUICTLSTestCertificate(t)
	serverCert, serverFingerprints := newQUICTLSTestCertificate(t)

	clientConf, err := newQUICTLSConfig(
		clientCert, DTLSRoleClient, []string{"roq-15", roqALPN}, serverFingerprints, false,
	)
	require.NoError(t, err)
	serverConf, err := newQUICTLSConfig(serverCert, DTLSRoleServer, []string{roqALPN}, clientFingerprints, false)
	require.NoError(t, err)

	client, server := quicTLSHandshake(t, clientConf, serverConf)
	require.NoError(t, client.err)
	require.NoError(t, server.err)
	require.Equal(t, roqALPN, client.state.NegotiatedProtocol)
}
