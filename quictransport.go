// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"context"
	"crypto/tls"
	"fmt"
	"sync"

	"github.com/pion/logging"
	"github.com/pion/webrtc/v4/internal/mux"
	"github.com/pion/webrtc/v4/internal/roq"
	"github.com/pion/webrtc/v4/internal/util"
	"github.com/pion/webrtc/v4/pkg/rtcerr"
)

// roqMaxPendingFlows bounds the flows with unknown identifiers that are buffered until opened.
const roqMaxPendingFlows = 8

// QUICTransport carries RTP and RTCP over a QUIC connection (RTP over QUIC, RoQ)
// on top of an ICETransport. The QUIC implementation is set with SettingEngine.SetQUICStack.
type QUICTransport struct {
	lock sync.RWMutex

	iceTransport      *ICETransport
	certificates      []Certificate
	remoteParameters  QUICParameters
	remoteCertificate []byte
	state             QUICTransportState

	onStateChangeHandler func(QUICTransportState)
	// internalOnStateChangeHandler lets the PeerConnection follow state changes next to the user's handler.
	internalOnStateChangeHandler func(QUICTransportState)

	cancelStart context.CancelFunc
	packetConn  *mux.PacketConn
	conn        QUICConnection
	session     *roq.Session
	flows       map[uint64]*roqFlowTransport

	// maxDatagramPayloadSize is the DATAGRAM payload limit reported by the QUIC stack, 0 if unknown.
	maxDatagramPayloadSize int

	api *API
	log logging.LeveledLogger
}

// NewQUICTransport creates a new QUICTransport.
// This constructor is part of the ORTC API. It is not
// meant to be used together with the basic WebRTC API.
func (api *API) NewQUICTransport(transport *ICETransport, certificates []Certificate) (*QUICTransport, error) {
	trans := &QUICTransport{
		iceTransport: transport,
		state:        QUICTransportStateNew,
		flows:        map[uint64]*roqFlowTransport{},
		api:          api,
		log:          api.settingEngine.LoggerFactory.NewLogger("QUICTransport"),
	}

	certs, err := validOrGeneratedCertificates(certificates)
	if err != nil {
		return nil, err
	}
	trans.certificates = certs

	return trans, nil
}

// ICETransport returns the ICETransport the QUIC connection runs on.
func (t *QUICTransport) ICETransport() *ICETransport {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.iceTransport
}

// State returns the current QUIC transport state.
func (t *QUICTransport) State() QUICTransportState {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.state
}

// OnStateChange sets a handler that is fired when the QUIC transport state changes.
func (t *QUICTransport) OnStateChange(f func(QUICTransportState)) {
	t.lock.Lock()
	defer t.lock.Unlock()
	t.onStateChangeHandler = f
}

// onStateChange notifies the handler if state is still the current state.
func (t *QUICTransport) onStateChange(state QUICTransportState) {
	t.lock.RLock()
	handler := t.onStateChangeHandler
	internalHandler := t.internalOnStateChangeHandler
	current := t.state
	t.lock.RUnlock()

	if current != state {
		return
	}
	if internalHandler != nil {
		internalHandler(state)
	}
	if handler != nil {
		handler(state)
	}
}

// GetLocalParameters returns the QUIC parameters of the local QUICTransport.
func (t *QUICTransport) GetLocalParameters() (QUICParameters, error) {
	fingerprints := []DTLSFingerprint{}
	for _, c := range t.certificates {
		prints, err := c.GetFingerprints()
		if err != nil {
			return QUICParameters{}, err
		}
		fingerprints = append(fingerprints, prints...)
	}

	return QUICParameters{
		Role:         DTLSRoleAuto,
		Fingerprints: fingerprints,
	}, nil
}

// GetRemoteCertificate returns the DER encoded certificate of the remote peer,
// or nil before the handshake completed.
func (t *QUICTransport) GetRemoteCertificate() []byte {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.remoteCertificate
}

// Start runs the QUIC handshake with the parameters of the remote QUICTransport.
// It blocks until the handshake completes, fails or Stop is called.
func (t *QUICTransport) Start(remoteParameters QUICParameters) error {
	return t.StartContext(context.Background(), remoteParameters)
}

// StartContext is like Start but aborts the handshake when ctx is done.
func (t *QUICTransport) StartContext(ctx context.Context, remoteParameters QUICParameters) error {
	stack := t.api.settingEngine.quicStack
	if stack == nil {
		return errQUICStackNotSet
	}

	ctx, role, tlsConf, err := t.prepareStart(ctx, remoteParameters)
	if err != nil {
		return err
	}
	t.onStateChange(QUICTransportStateConnecting)

	conf := QUICConfig{EnableDatagrams: true}
	var conn QUICConnection
	if role == DTLSRoleClient {
		conn, err = stack.Dial(ctx, t.packetConn, t.packetConn.RemoteAddr(), tlsConf, conf)
	} else {
		conn, err = stack.Accept(ctx, t.packetConn, tlsConf, conf)
	}
	if err != nil {
		return t.failStart(err)
	}

	return t.completeStart(conn) //nolint:contextcheck // the connection outlives ctx
}

func (t *QUICTransport) prepareStart(
	ctx context.Context,
	remoteParameters QUICParameters,
) (context.Context, DTLSRole, *tls.Config, error) {
	t.lock.Lock()
	defer t.lock.Unlock()

	if t.iceTransport == nil {
		return nil, 0, nil, errICEConnectionNotStarted
	}
	if t.state != QUICTransportStateNew {
		return nil, 0, nil, &rtcerr.InvalidStateError{Err: fmt.Errorf("%w: %s", errQUICInvalidStart, t.state)}
	}

	role := resolveTLSRole(remoteParameters.Role, t.api.settingEngine.answeringDTLSRole, t.iceTransport.Role())
	tlsConf, err := newQUICTLSConfig(
		t.certificates[0],
		role,
		t.api.settingEngine.roqALPN,
		remoteParameters.Fingerprints,
		t.api.settingEngine.disableCertificateFingerprintVerification,
	)
	if err != nil {
		return nil, 0, nil, err
	}

	t.remoteParameters = remoteParameters
	t.packetConn = mux.NewPacketConn(t.iceTransport.newEndpoint(mux.MatchQUIC))
	ctx, t.cancelStart = context.WithCancel(ctx)
	t.state = QUICTransportStateConnecting

	return ctx, role, tlsConf, nil
}

func (t *QUICTransport) failStart(err error) error {
	t.lock.Lock()
	t.cancelStart()
	_ = t.packetConn.Close()
	if t.state == QUICTransportStateClosed {
		t.lock.Unlock()

		return err
	}
	t.state = QUICTransportStateFailed
	t.lock.Unlock()
	t.onStateChange(QUICTransportStateFailed)

	return err
}

func (t *QUICTransport) completeStart(conn QUICConnection) error {
	connState := conn.ConnectionState()

	t.lock.Lock()
	if t.state != QUICTransportStateConnecting {
		t.lock.Unlock()
		_ = conn.CloseWithError(uint64(roq.ErrorCodeNoError), "")

		return errQUICTransportClosed
	}
	if !connState.SupportsDatagrams || len(connState.TLS.PeerCertificates) == 0 {
		err := errQUICNoDatagrams
		if len(connState.TLS.PeerCertificates) == 0 {
			err = errNoRemoteCertificate
		}
		t.state = QUICTransportStateFailed
		t.cancelStart()
		t.lock.Unlock()
		_ = conn.CloseWithError(uint64(roq.ErrorCodeExpectationUnmet), err.Error())
		_ = t.packetConn.Close()
		t.onStateChange(QUICTransportStateFailed)

		return err
	}

	t.remoteCertificate = connState.TLS.PeerCertificates[0].Raw
	t.conn = conn
	t.session = roq.NewSession(quicRoQConn{conn}, roq.SessionConfig{MaxPendingFlows: roqMaxPendingFlows})
	var openErrs []error
	for _, flow := range t.flows {
		openErrs = append(openErrs, flow.open(t.session))
	}
	t.state = QUICTransportStateConnected
	t.lock.Unlock()

	go t.watchClose(conn)
	t.onStateChange(QUICTransportStateConnected)

	return util.FlattenErrs(openErrs)
}

// watchClose closes the transport once the peer closes the connection or it breaks.
func (t *QUICTransport) watchClose(conn QUICConnection) {
	<-conn.Context().Done()

	t.lock.RLock()
	connected := t.state == QUICTransportStateConnected && t.conn == conn
	t.lock.RUnlock()
	if !connected {
		return
	}
	t.log.Debugf("QUIC connection closed: %v", context.Cause(conn.Context()))
	_ = t.Stop()
}

// Stop closes the QUIC connection and all RTP streams of the transport.
func (t *QUICTransport) Stop() error {
	t.lock.Lock()
	if t.state == QUICTransportStateClosed {
		t.lock.Unlock()

		return nil
	}
	t.state = QUICTransportStateClosed
	if t.cancelStart != nil {
		t.cancelStart()
	}
	flows := make([]*roqFlowTransport, 0, len(t.flows))
	for _, flow := range t.flows {
		flows = append(flows, flow)
	}
	session, packetConn := t.session, t.packetConn
	t.lock.Unlock()

	var closeErrs []error
	for _, flow := range flows {
		closeErrs = append(closeErrs, flow.close())
	}
	if session != nil {
		closeErrs = append(closeErrs, session.Close())
	}
	if packetConn != nil {
		closeErrs = append(closeErrs, packetConn.Close())
	}
	t.onStateChange(QUICTransportStateClosed)

	return util.FlattenErrs(closeErrs)
}

// flowTransport returns the RTP transport of a RoQ flow, opening the flow on first use.
func (t *QUICTransport) flowTransport(flowID uint64) (*roqFlowTransport, error) {
	if flowID > roq.MaxVarint {
		return nil, roq.ErrVarintTooLarge
	}

	t.lock.Lock()
	defer t.lock.Unlock()
	if t.state == QUICTransportStateClosed || t.state == QUICTransportStateFailed {
		return nil, errQUICTransportClosed
	}
	if flow, ok := t.flows[flowID]; ok {
		return flow, nil
	}
	flow := newRoQFlowTransport(t, flowID)
	if t.session != nil {
		if err := flow.open(t.session); err != nil {
			return nil, err
		}
	}
	t.flows[flowID] = flow

	return flow, nil
}

// setMaxDatagramPayloadSize lowers the DATAGRAM payload limit after the QUIC stack reported it.
func (t *QUICTransport) setMaxDatagramPayloadSize(size int) {
	t.lock.Lock()
	defer t.lock.Unlock()
	if size <= 0 || (t.maxDatagramPayloadSize != 0 && size >= t.maxDatagramPayloadSize) {
		return
	}
	t.log.Warnf("QUIC DATAGRAM payload limit lowered to %d bytes", size)
	t.maxDatagramPayloadSize = size
}

func (t *QUICTransport) getMaxDatagramPayloadSize() int {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.maxDatagramPayloadSize
}

// quicRoQConn adapts a QUICConnection to roq.Conn.
type quicRoQConn struct {
	QUICConnection
}

func (c quicRoQConn) OpenUniStream(ctx context.Context) (roq.SendStream, error) {
	stream, err := c.QUICConnection.OpenUniStream(ctx)
	if err != nil {
		return nil, err
	}

	return quicRoQSendStream{stream}, nil
}

func (c quicRoQConn) AcceptUniStream(ctx context.Context) (roq.ReceiveStream, error) {
	stream, err := c.QUICConnection.AcceptUniStream(ctx)
	if err != nil {
		return nil, err
	}

	return quicRoQReceiveStream{stream}, nil
}

func (c quicRoQConn) CloseWithError(code roq.ErrorCode, reason string) error {
	return c.QUICConnection.CloseWithError(uint64(code), reason)
}

type quicRoQSendStream struct {
	QUICSendStream
}

func (s quicRoQSendStream) CancelWrite(code roq.ErrorCode) {
	s.QUICSendStream.CancelWrite(uint64(code))
}

type quicRoQReceiveStream struct {
	QUICReceiveStream
}

func (s quicRoQReceiveStream) CancelRead(code roq.ErrorCode) {
	s.QUICReceiveStream.CancelRead(uint64(code))
}
