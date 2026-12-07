// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"errors"
	"io"
	"slices"
	"sync"

	"github.com/pion/interceptor"
	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/transport/v5/packetio"
	"github.com/pion/webrtc/v4/internal/roq"
)

// roqFlowTransport is the rtpTransport of one RoQ flow of a QUICTransport.
// Read streams can be opened before the QUIC connection is up, writes need the open flow.
type roqFlowTransport struct {
	transport *QUICTransport
	id        uint64
	public    *RoQFlow

	rtp  *roqDemux
	rtcp *roqRTCPDemux

	readyCh chan struct{}
	flow    *roq.Flow // set before readyCh is closed

	lock             sync.Mutex
	simulcastStreams []simulcastStreamPair
	closed           bool
}

func newRoQFlowTransport(transport *QUICTransport, id uint64) *roqFlowTransport {
	bufferFactory := transport.api.settingEngine.BufferFactory

	flow := &roqFlowTransport{
		transport: transport,
		id:        id,
		rtp:       newRoQDemux(packetio.RTPBufferPacket, bufferFactory),
		rtcp:      &roqRTCPDemux{roqDemux: newRoQDemux(packetio.RTCPBufferPacket, bufferFactory)},
		readyCh:   make(chan struct{}),
	}
	flow.public = &RoQFlow{transport: flow}

	return flow
}

// open binds the flow to session and starts demultiplexing it. The caller holds the transport lock.
func (f *roqFlowTransport) open(session *roq.Session) error {
	flow, err := session.NewFlow(f.id)
	if err != nil {
		return err
	}
	f.flow = flow
	go f.readLoop(flow.ReadRTP, f.rtp.deliverRTP)
	go f.readLoop(flow.ReadRTCP, f.rtcp.deliverRTCP)
	close(f.readyCh)

	return nil
}

func (f *roqFlowTransport) readLoop(read func([]byte) (int, error), deliver func([]byte)) {
	buf := make([]byte, roq.DefaultMaxPacketSize)
	for {
		n, err := read(buf)
		if errors.Is(err, io.ErrShortBuffer) {
			continue
		}
		if err != nil {
			return
		}
		deliver(buf[:n])
	}
}

// close closes the flow and all of its read streams.
func (f *roqFlowTransport) close() error {
	f.lock.Lock()
	if f.closed {
		f.lock.Unlock()

		return nil
	}
	f.closed = true
	streams := f.simulcastStreams
	f.simulcastStreams = nil
	f.lock.Unlock()

	var closeErrs []error
	for _, pair := range streams {
		closeErrs = append(closeErrs, pair.rtp.Close(), pair.rtcp.Close())
	}
	f.rtp.close()
	f.rtcp.close()
	if f.isReady() {
		closeErrs = append(closeErrs, f.flow.Close())
	}

	return errors.Join(closeErrs...)
}

func (f *roqFlowTransport) isReady() bool {
	select {
	case <-f.readyCh:
		return true
	default:
		return false
	}
}

// write sends one RTP or RTCP packet and lowers the transport's packet size limit if the stack rejects its size.
func (f *roqFlowTransport) write(pkt []byte) (int, error) {
	if !f.isReady() {
		return 0, errQUICTransportNotConnected
	}
	n, err := f.flow.Write(pkt)
	var tooLarge *QUICDatagramTooLargeError
	if errors.As(err, &tooLarge) {
		f.transport.setMaxDatagramPayloadSize(tooLarge.MaxPayloadSize)
	}

	return n, err
}

// maxRTPPacketSize returns the largest RTP packet that fits into a DATAGRAM of this flow.
func (f *roqFlowTransport) maxRTPPacketSize() int {
	size := outboundMTU
	if limit := f.transport.getMaxDatagramPayloadSize(); limit > 0 {
		size = min(size, limit-roq.DatagramOverhead(f.id))
	}

	return size
}

func (f *roqFlowTransport) ready() <-chan struct{} {
	return f.readyCh
}

// want returns nil: the QUIC connection is started by QUICTransport.Start.
func (f *roqFlowTransport) want() error {
	return nil
}

func (f *roqFlowTransport) openRTPWriteStream() (rtpStreamWriter, error) {
	if !f.isReady() {
		return nil, errQUICTransportNotConnected
	}

	return &roqRTPWriter{flow: f}, nil
}

func (f *roqFlowTransport) openRTCPReadStream(ssrc SSRC) (rtcpStreamReader, error) {
	return f.rtcp.openReadStream(uint32(ssrc))
}

func (f *roqFlowTransport) streamsForSSRC(
	ssrc SSRC,
	streamInfo *interceptor.StreamInfo,
) (*streamsForSSRCResult, error) {
	rtpReadStream, err := f.rtp.openReadStream(uint32(ssrc))
	if err != nil {
		return nil, err
	}
	rtcpReadStream, err := f.rtcp.openReadStream(uint32(ssrc))
	if err != nil {
		return nil, err
	}

	return bindStreamsForSSRC(f.transport.api, rtpReadStream, rtcpReadStream, streamInfo), nil
}

func (f *roqFlowTransport) acceptRTPStream() (rtpStreamReader, rtcpStreamReader, SSRC, error) {
	rtpStream, ssrc, err := f.rtp.accept()
	if err != nil {
		return nil, nil, 0, err
	}
	rtcpStream, err := f.rtcp.openReadStream(ssrc)
	if err != nil {
		return nil, nil, 0, err
	}

	return rtpStream, rtcpStream, SSRC(ssrc), nil
}

func (f *roqFlowTransport) acceptRTCPStream() (rtcpStreamReader, SSRC, error) {
	stream, ssrc, err := f.rtcp.accept()
	if err != nil {
		return nil, 0, err
	}

	return stream, SSRC(ssrc), nil
}

func (f *roqFlowTransport) storeSimulcastStream(rtpStream rtpStreamReader, rtcpStream rtcpStreamReader) bool {
	f.lock.Lock()
	defer f.lock.Unlock()
	if f.closed {
		return false
	}
	f.simulcastStreams = append(f.simulcastStreams, simulcastStreamPair{rtpStream, rtcpStream})

	return true
}

func (f *roqFlowTransport) removeSimulcastStream(rtpStream rtpStreamReader) {
	f.lock.Lock()
	defer f.lock.Unlock()
	f.simulcastStreams = slices.DeleteFunc(f.simulcastStreams, func(pair simulcastStreamPair) bool {
		return pair.rtp == rtpStream
	})
}

func (f *roqFlowTransport) WriteRTCP(pkts []rtcp.Packet) (int, error) {
	raw, err := rtcp.Marshal(pkts)
	if err != nil {
		return 0, err
	}

	return f.write(raw)
}

// roqRTPWriter writes RTP packets to a RoQ flow.
type roqRTPWriter struct {
	flow *roqFlowTransport

	mu  sync.Mutex
	buf []byte
}

func (w *roqRTPWriter) Write(b []byte) (int, error) {
	return w.flow.write(b)
}

func (w *roqRTPWriter) WriteRTP(header *rtp.Header, payload []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	size := header.MarshalSize() + len(payload)
	if cap(w.buf) < size {
		w.buf = make([]byte, size)
	}
	buf := w.buf[:size]
	n, err := header.MarshalTo(buf)
	if err != nil {
		return 0, err
	}
	copy(buf[n:], payload)

	return w.flow.write(buf)
}
