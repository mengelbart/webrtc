// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package mux

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// selectedPairAddr is a stable address standing for one end of the selected ICE candidate pair.
type selectedPairAddr string

func (a selectedPairAddr) Network() string { return "ice" }
func (a selectedPairAddr) String() string  { return string(a) }

const (
	packetConnLocalAddr  selectedPairAddr = "local"
	packetConnRemoteAddr selectedPairAddr = "remote"
)

// PacketConn adapts an Endpoint to a net.PacketConn for a single remote peer.
// Writes always go to the currently selected ICE candidate pair, ignoring the
// destination address, and reads report RemoteAddr as the source. The peer thus
// keeps a stable address across candidate pair changes and ICE restarts.
type PacketConn struct {
	endpoint      *Endpoint
	writeDeadline atomic.Pointer[time.Time]
	closeOnce     sync.Once
	closed        atomic.Bool
	closeErr      error
}

// NewPacketConn returns a PacketConn that reads from and writes to e.
// Closing the PacketConn closes e.
func NewPacketConn(e *Endpoint) *PacketConn {
	return &PacketConn{endpoint: e}
}

// ReadFrom reads the next packet matched by the Endpoint.
func (p *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.endpoint.Read(b)
	if err != nil {
		if errors.Is(err, io.EOF) || p.closed.Load() {
			return 0, nil, net.ErrClosed
		}

		return 0, nil, err
	}

	return n, packetConnRemoteAddr, nil
}

// WriteTo writes b to the currently selected ICE candidate pair. addr is ignored.
func (p *PacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	if p.closed.Load() {
		return 0, net.ErrClosed
	}
	if d := p.writeDeadline.Load(); d != nil && !d.IsZero() && !time.Now().Before(*d) {
		return 0, os.ErrDeadlineExceeded
	}

	n, err := p.endpoint.Write(b)
	if errors.Is(err, io.ErrClosedPipe) {
		return n, net.ErrClosed
	}

	return n, err
}

// Close closes the underlying Endpoint and removes it from the Mux.
func (p *PacketConn) Close() error {
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		p.closeErr = p.endpoint.Close()
	})

	return p.closeErr
}

// LocalAddr returns a fixed address standing for the local candidate of the selected pair.
func (p *PacketConn) LocalAddr() net.Addr {
	return packetConnLocalAddr
}

// RemoteAddr returns a fixed address standing for the remote candidate of the selected pair.
func (p *PacketConn) RemoteAddr() net.Addr {
	return packetConnRemoteAddr
}

// SetDeadline sets the read and write deadlines of this PacketConn only.
func (p *PacketConn) SetDeadline(t time.Time) error {
	if err := p.SetReadDeadline(t); err != nil {
		return err
	}

	return p.SetWriteDeadline(t)
}

// SetReadDeadline sets the read deadline of this PacketConn only.
func (p *PacketConn) SetReadDeadline(t time.Time) error {
	return p.endpoint.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline of this PacketConn only.
// The deadline is checked before each write.
func (p *PacketConn) SetWriteDeadline(t time.Time) error {
	p.writeDeadline.Store(&t)

	return nil
}
