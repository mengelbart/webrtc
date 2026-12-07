// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"github.com/pion/rtcp"
	"github.com/pion/sdp/v3"
)

// initSecureTransports creates the DTLSTransport and, if RTP over QUIC is enabled, the QUICTransport.
func (pc *PeerConnection) initSecureTransports() error {
	dtlsTransport, err := pc.api.NewDTLSTransport(pc.iceTransport, pc.configuration.Certificates)
	if err != nil {
		return err
	}
	pc.dtlsTransport = dtlsTransport

	pc.roqUndeclaredFlows = map[uint64]struct{}{}
	if !pc.api.settingEngine.rtpOverQUIC {
		return nil
	}

	quicTransport, err := pc.api.NewQUICTransport(pc.iceTransport, pc.configuration.Certificates)
	if err != nil {
		return err
	}
	quicTransport.internalOnStateChangeHandler = pc.onQUICTransportStateChange
	pc.quicTransport = quicTransport

	return nil
}

func (pc *PeerConnection) onQUICTransportStateChange(state QUICTransportState) {
	pc.updateConnectionState(pc.ICEConnectionState(), pc.secureTransportState())

	if state != QUICTransportStateClosed || pc.isClosed.Load() {
		return
	}
	pc.log.Info("Closing PeerConnection after the QUIC connection closed")
	go func() {
		if err := pc.Close(); err != nil {
			pc.log.Warnf("Failed to close PeerConnection after the QUIC connection closed: %s", err)
		}
	}()
}

// mediaOverQUIC reports whether the last answer negotiated RTP over QUIC.
func (pc *PeerConnection) mediaOverQUIC() bool {
	pc.mu.RLock()
	defer pc.mu.RUnlock()

	return pc.rtpTransportKind == rtpTransportKindRoQ && pc.quicTransport != nil
}

// rtpTransportForMID returns the transport that carries the media section with the given MID.
func (pc *PeerConnection) rtpTransportForMID(mid string) (rtpTransport, error) {
	pc.mu.RLock()
	kind := pc.rtpTransportKind
	flowID, ok := pc.roqFlowIDs[mid]
	if !ok {
		flowID = pc.roqBundleFlowID
	}
	quicTransport := pc.quicTransport
	pc.mu.RUnlock()

	if kind != rtpTransportKindRoQ {
		return pc.dtlsTransport, nil
	}
	if quicTransport == nil {
		return nil, errQUICTransportClosed
	}

	return quicTransport.flowTransport(flowID)
}

// bindSenderTransport points a sender that has not started sending to the transport of its media section.
func (pc *PeerConnection) bindSenderTransport(transceiver *RTPTransceiver, sender *RTPSender) error {
	transport, err := pc.rtpTransportForMID(transceiver.Mid())
	if err != nil {
		return err
	}
	sender.setTransport(transport)

	return nil
}

// bindReceiverTransport points a receiver that has not started receiving to the transport of its media section.
func (pc *PeerConnection) bindReceiverTransport(mid string, receiver *RTPReceiver) error {
	transport, err := pc.rtpTransportForMID(mid)
	if err != nil {
		return err
	}
	receiver.setTransport(transport)

	return nil
}

// mediaTransports returns the transports that carry the negotiated audio and video.
func (pc *PeerConnection) mediaTransports() ([]rtpTransport, error) {
	if !pc.mediaOverQUIC() {
		return []rtpTransport{pc.dtlsTransport}, nil
	}

	pc.mu.RLock()
	flowIDs := []uint64{pc.roqBundleFlowID}
	for _, flowID := range pc.roqFlowIDs {
		flowIDs = append(flowIDs, flowID)
	}
	pc.mu.RUnlock()

	transports := []rtpTransport{}
	seen := map[uint64]bool{}
	for _, flowID := range flowIDs {
		if seen[flowID] {
			continue
		}
		seen[flowID] = true
		flow, err := pc.quicTransport.flowTransport(flowID)
		if err != nil {
			return nil, err
		}
		transports = append(transports, flow)
	}

	return transports, nil
}

// startMediaTransports starts the media transports and their undeclared media processors.
func (pc *PeerConnection) startMediaTransports() {
	transports, err := pc.mediaTransports()
	if err != nil {
		pc.log.Warnf("Failed to open RTP transport: %s", err)

		return
	}

	for _, transport := range transports {
		if err := transport.want(); err != nil {
			pc.log.Warnf("Failed to start RTP transport: %s", err)
		}

		flow, isFlow := transport.(*roqFlowTransport)
		if !isFlow {
			if pc.undeclaredStarted.CompareAndSwap(false, true) {
				pc.undeclaredMediaProcessor(transport)
			}

			continue
		}

		pc.mu.Lock()
		_, started := pc.roqUndeclaredFlows[flow.id]
		pc.roqUndeclaredFlows[flow.id] = struct{}{}
		pc.mu.Unlock()
		if !started {
			pc.undeclaredMediaProcessor(transport)
		}
	}
}

// rtcpTransport returns the transport for an RTCP packet: the one of the sender or receiver owning
// one of its SSRCs, or the transport of the BUNDLE group.
func (pc *PeerConnection) rtcpTransport(pkt rtcp.Packet) (rtpTransport, error) {
	if !pc.mediaOverQUIC() {
		return pc.dtlsTransport, nil
	}

	transceivers := pc.GetTransceivers()
	for _, ssrc := range pkt.DestinationSSRC() {
		for _, transceiver := range transceivers {
			if sender := transceiver.Sender(); sender != nil {
				if transport, ok := sender.transportForSSRC(SSRC(ssrc)); ok {
					return transport, nil
				}
			}
			if receiver := transceiver.Receiver(); receiver != nil {
				if transport, ok := receiver.transportForSSRC(SSRC(ssrc)); ok {
					return transport, nil
				}
			}
		}
	}

	pc.mu.RLock()
	bundleFlowID := pc.roqBundleFlowID
	pc.mu.RUnlock()

	return pc.quicTransport.flowTransport(bundleFlowID)
}

// writeRTCPPerTransport writes each RTCP packet to the transport of its SSRCs,
// keeping packets for the same transport in one compound packet.
func (pc *PeerConnection) writeRTCPPerTransport(pkts []rtcp.Packet) (int, error) {
	var order []rtpTransport
	byTransport := map[rtpTransport][]rtcp.Packet{}
	for _, pkt := range pkts {
		transport, err := pc.rtcpTransport(pkt)
		if err != nil {
			return 0, err
		}
		if _, ok := byTransport[transport]; !ok {
			order = append(order, transport)
		}
		byTransport[transport] = append(byTransport[transport], pkt)
	}

	written := 0
	for _, transport := range order {
		n, err := transport.WriteRTCP(byTransport[transport])
		written += n
		if err != nil {
			return written, err
		}
	}

	return written, nil
}

// secureTransportState returns the state of the transports securing media and data,
// aggregated as the W3C PeerConnectionState algorithm does for DTLS transports.
func (pc *PeerConnection) secureTransportState() DTLSTransportState {
	dtlsState := pc.dtlsTransport.State()
	if !pc.mediaOverQUIC() {
		return dtlsState
	}

	states := []DTLSTransportState{quicStateAsDTLSState(pc.quicTransport.State())}
	// DTLS only runs for data channels next to RTP over QUIC.
	if dtlsState != DTLSTransportStateNew {
		states = append(states, dtlsState)
	}

	return aggregateTransportStates(states...)
}

func quicStateAsDTLSState(state QUICTransportState) DTLSTransportState {
	switch state {
	case QUICTransportStateConnecting:
		return DTLSTransportStateConnecting
	case QUICTransportStateConnected:
		return DTLSTransportStateConnected
	case QUICTransportStateClosed:
		return DTLSTransportStateClosed
	case QUICTransportStateFailed:
		return DTLSTransportStateFailed
	default:
		return DTLSTransportStateNew
	}
}

// aggregateTransportStates reduces the states of several transports to the single state that
// leads updateConnectionState to the same PeerConnectionState as considering each of them.
func aggregateTransportStates(states ...DTLSTransportState) DTLSTransportState {
	count := map[DTLSTransportState]int{}
	for _, state := range states {
		count[state]++
	}

	switch {
	case count[DTLSTransportStateFailed] > 0:
		return DTLSTransportStateFailed
	case len(states) == 0 || count[DTLSTransportStateNew]+count[DTLSTransportStateClosed] == len(states):
		if count[DTLSTransportStateNew] == 0 && len(states) > 0 {
			return DTLSTransportStateClosed
		}

		return DTLSTransportStateNew
	case count[DTLSTransportStateNew]+count[DTLSTransportStateConnecting] > 0:
		return DTLSTransportStateConnecting
	default:
		return DTLSTransportStateConnected
	}
}

// negotiatedDataChannel returns the accepted application media section of desc, or nil.
func negotiatedDataChannel(desc *SessionDescription) *sdp.MediaDescription {
	media := haveDataChannel(desc)
	if media == nil {
		return nil
	}
	// RFC 8843 Section 6 permits bundle-only media sections to use port zero.
	if _, bundleOnly := media.Attribute("bundle-only"); media.MediaName.Port.Value == 0 && !bundleOnly {
		return nil
	}

	return media
}
