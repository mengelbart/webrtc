// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"encoding/binary"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/pion/rtcp"
	"github.com/pion/transport/v5/packetio"
)

// roqStreamBufferSize limits the bytes queued per SSRC, as for SRTP read streams.
const roqStreamBufferSize = 1000 * 1000

const rtpSSRCOffset = 8

// roqPacketBuffer adapts a packetio.Buffer to io.ReadWriteCloser.
type roqPacketBuffer struct {
	*packetio.Buffer
}

func (b roqPacketBuffer) Read(p []byte) (int, error) {
	n, _, err := b.Buffer.Read(p, nil)

	return n, err
}

func (b roqPacketBuffer) Write(p []byte) (int, error) {
	return b.Buffer.Write(p, nil)
}

// roqReadStream queues the RTP or RTCP packets of one SSRC received on a RoQ flow.
type roqReadStream struct {
	demux  *roqDemux
	ssrc   uint32
	buffer io.ReadWriteCloser

	mu     sync.Mutex
	peeked [][]byte
}

// Read reads the next packet, returning peeked packets first.
func (r *roqReadStream) Read(b []byte) (int, error) {
	r.mu.Lock()
	if len(r.peeked) > 0 {
		pkt := r.peeked[0]
		if len(pkt) > len(b) {
			r.mu.Unlock()

			return 0, io.ErrShortBuffer
		}
		r.peeked[0] = nil
		r.peeked = r.peeked[1:]
		r.mu.Unlock()

		return copy(b, pkt), nil
	}
	r.mu.Unlock()

	return r.buffer.Read(b)
}

// Peek reads the next packet and keeps it for the following Read.
func (r *roqReadStream) Peek(b []byte) (int, error) {
	n, err := r.buffer.Read(b)
	if err != nil {
		return n, err
	}
	r.mu.Lock()
	r.peeked = append(r.peeked, slices.Clone(b[:n]))
	r.mu.Unlock()

	return n, nil
}

func (r *roqReadStream) SetReadDeadline(t time.Time) error {
	if d, ok := r.buffer.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}

	return nil
}

// Close closes the stream. Later packets of the SSRC open a new stream.
func (r *roqReadStream) Close() error {
	r.demux.remove(r)

	return r.buffer.Close()
}

// roqDemux splits the RTP or RTCP packets of a RoQ flow into read streams by SSRC.
type roqDemux struct {
	packetType    packetio.BufferPacketType
	bufferFactory func(packetType packetio.BufferPacketType, ssrc uint32) io.ReadWriteCloser

	mu         sync.Mutex
	streams    map[uint32]*roqReadStream
	closed     bool
	newStreams chan *roqReadStream
	done       chan struct{}
}

func newRoQDemux(
	packetType packetio.BufferPacketType,
	bufferFactory func(packetType packetio.BufferPacketType, ssrc uint32) io.ReadWriteCloser,
) *roqDemux {
	return &roqDemux{
		packetType:    packetType,
		bufferFactory: bufferFactory,
		streams:       map[uint32]*roqReadStream{},
		newStreams:    make(chan *roqReadStream),
		done:          make(chan struct{}),
	}
}

// getOrCreate returns the stream of ssrc and whether it was created, or nil after close.
func (d *roqDemux) getOrCreate(ssrc uint32) (*roqReadStream, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, false
	}
	if stream, ok := d.streams[ssrc]; ok {
		return stream, false
	}

	var buffer io.ReadWriteCloser
	if d.bufferFactory != nil {
		buffer = d.bufferFactory(d.packetType, ssrc)
	} else {
		b := packetio.NewBuffer()
		b.SetLimitSize(roqStreamBufferSize)
		buffer = roqPacketBuffer{b}
	}
	stream := &roqReadStream{demux: d, ssrc: ssrc, buffer: buffer}
	d.streams[ssrc] = stream

	return stream, true
}

// openReadStream returns the stream of ssrc, creating it without notifying accept.
func (d *roqDemux) openReadStream(ssrc uint32) (*roqReadStream, error) {
	stream, _ := d.getOrCreate(ssrc)
	if stream == nil {
		return nil, errQUICTransportClosed
	}

	return stream, nil
}

// accept blocks until a packet of an SSRC without a stream arrives.
func (d *roqDemux) accept() (*roqReadStream, uint32, error) {
	select {
	case stream := <-d.newStreams:
		return stream, stream.ssrc, nil
	case <-d.done:
		return nil, 0, io.EOF
	}
}

// deliver queues pkt on the stream of ssrc. Like SRTP, it blocks until a new stream is accepted.
func (d *roqDemux) deliver(ssrc uint32, pkt []byte) {
	stream, isNew := d.getOrCreate(ssrc)
	if stream == nil {
		return
	}
	if isNew {
		select {
		case d.newStreams <- stream:
		case <-d.done:
			return
		}
	}
	// A full buffer drops the packet.
	_, _ = stream.buffer.Write(pkt)
}

func (d *roqDemux) remove(stream *roqReadStream) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.streams[stream.ssrc] == stream {
		delete(d.streams, stream.ssrc)
	}
}

// close closes all streams and unblocks accept and deliver.
func (d *roqDemux) close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()

		return
	}
	d.closed = true
	streams := make([]*roqReadStream, 0, len(d.streams))
	for _, stream := range d.streams {
		streams = append(streams, stream)
	}
	d.streams = map[uint32]*roqReadStream{}
	close(d.done)
	d.mu.Unlock()

	for _, stream := range streams {
		_ = stream.buffer.Close()
	}
}

// deliverRTP queues an RTP packet by its SSRC.
func (d *roqDemux) deliverRTP(pkt []byte) {
	if len(pkt) < rtpSSRCOffset+4 {
		return
	}
	d.deliver(binary.BigEndian.Uint32(pkt[rtpSSRCOffset:]), pkt)
}

// roqRTCPDemux splits compound RTCP packets by destination SSRC like an SRTCP session.
type roqRTCPDemux struct {
	*roqDemux
	rawPackets    []rtcp.RawPacket
	destinations  []uint32
	compoundSSRCs []uint32
}

// deliverRTCP queues every packet of a compound RTCP packet on the streams of its destination SSRCs.
// Packets without a destination of their own go to every destination of the compound packet.
func (d *roqRTCPDemux) deliverRTCP(buf []byte) {
	var err error
	d.rawPackets, err = rtcp.AppendRawPackets(d.rawPackets[:0], buf)
	if err != nil {
		return
	}

	compoundComputed := false
	for _, pkt := range d.rawPackets {
		d.destinations, err = pkt.ParseDestinationSSRC(d.destinations[:0])
		if err != nil {
			continue
		}
		destinations := dedupeSSRCs(d.destinations)
		if len(destinations) == 0 {
			if !compoundComputed {
				d.compoundSSRCs = appendDestinationSSRCs(d.compoundSSRCs[:0], d.rawPackets)
				compoundComputed = true
			}
			destinations = d.compoundSSRCs
		}
		for _, ssrc := range destinations {
			d.deliver(ssrc, pkt)
		}
	}
}

func dedupeSSRCs(ssrcs []uint32) []uint32 {
	if len(ssrcs) < 2 {
		return ssrcs
	}
	slices.Sort(ssrcs)

	return slices.Compact(ssrcs)
}

func appendDestinationSSRCs(dst []uint32, pkts []rtcp.RawPacket) []uint32 {
	for _, pkt := range pkts {
		count := len(dst)
		var err error
		if dst, err = pkt.ParseDestinationSSRC(dst); err != nil {
			dst = dst[:count]
		}
	}

	return dedupeSSRCs(dst)
}
