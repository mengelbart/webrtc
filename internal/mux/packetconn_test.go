// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package mux

import (
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/transport/v5/test"
	"github.com/stretchr/testify/require"
)

// selectedPairConn records writes and reports a changeable remote address like ice.Conn.
type selectedPairConn struct {
	net.Conn
	remote atomic.Pointer[net.UDPAddr]
	writes chan []byte
}

func (c *selectedPairConn) Write(b []byte) (int, error) {
	c.writes <- append([]byte{}, b...)

	return len(b), nil
}

func (c *selectedPairConn) RemoteAddr() net.Addr {
	return c.remote.Load()
}

func newPacketConnTest(t *testing.T) (*Mux, *selectedPairConn, net.Conn) {
	t.Helper()

	ca, cb := net.Pipe()
	conn := &selectedPairConn{Conn: ca, writes: make(chan []byte, 16)}
	conn.remote.Store(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1000})
	m := NewMux(Config{Conn: conn, BufferSize: testPipeBufferSize, LoggerFactory: logging.NewDefaultLoggerFactory()})

	t.Cleanup(func() {
		require.NoError(t, m.Close())
		_ = cb.Close()
	})

	return m, conn, cb
}

func TestPacketConnFollowsSelectedPair(t *testing.T) {
	lim := test.TimeOut(2 * time.Second)
	defer lim.Stop()

	m, conn, peer := newPacketConnTest(t)
	pc := NewPacketConn(m.NewEndpoint(MatchQUIC))
	var _ net.PacketConn = pc

	buf := make([]byte, testPipeBufferSize)
	for _, remote := range []*net.UDPAddr{
		{IP: net.IPv4(10, 0, 0, 1), Port: 1000},
		{IP: net.IPv4(10, 0, 0, 2), Port: 2000},
	} {
		conn.remote.Store(remote)

		_, err := peer.Write([]byte{0xc0, 1, 2})
		require.NoError(t, err)
		n, addr, err := pc.ReadFrom(buf)
		require.NoError(t, err)
		require.Equal(t, []byte{0xc0, 1, 2}, buf[:n])
		require.Equal(t, pc.RemoteAddr(), addr)

		n, err = pc.WriteTo([]byte{0x40, 3}, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 9})
		require.NoError(t, err)
		require.Equal(t, 2, n)
		require.Equal(t, []byte{0x40, 3}, <-conn.writes)
	}

	require.Equal(t, "ice", pc.LocalAddr().Network())
	require.NotEqual(t, pc.LocalAddr(), pc.RemoteAddr())
	require.NoError(t, pc.Close())
}

func TestPacketConnDeadlines(t *testing.T) {
	lim := test.TimeOut(2 * time.Second)
	defer lim.Stop()

	m, conn, _ := newPacketConnTest(t)
	pc := NewPacketConn(m.NewEndpoint(MatchQUIC))
	other := m.NewEndpoint(MatchDTLS)

	require.NoError(t, pc.SetDeadline(time.Now().Add(-time.Second)))

	_, _, err := pc.ReadFrom(make([]byte, testPipeBufferSize))
	var netErr net.Error
	require.ErrorAs(t, err, &netErr)
	require.True(t, netErr.Timeout())

	_, err = pc.WriteTo([]byte{0x40}, nil)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	// Deadlines do not affect other endpoints on the same Mux.
	_, err = other.Write([]byte{20})
	require.NoError(t, err)
	require.Equal(t, []byte{20}, <-conn.writes)

	require.NoError(t, pc.SetDeadline(time.Time{}))
	_, err = pc.WriteTo([]byte{0x40}, nil)
	require.NoError(t, err)
	require.Equal(t, []byte{0x40}, <-conn.writes)

	require.NoError(t, pc.Close())
	require.NoError(t, other.Close())
}

func TestPacketConnClose(t *testing.T) {
	lim := test.TimeOut(2 * time.Second)
	defer lim.Stop()

	mux, _, _ := newPacketConnTest(t)
	pc := NewPacketConn(mux.NewEndpoint(MatchQUIC))

	readErr := make(chan error, 1)
	go func() {
		_, _, err := pc.ReadFrom(make([]byte, testPipeBufferSize))
		readErr <- err
	}()

	require.NoError(t, pc.Close())
	require.NoError(t, pc.Close())
	require.ErrorIs(t, <-readErr, net.ErrClosed)

	_, err := pc.WriteTo([]byte{0x40}, nil)
	require.ErrorIs(t, err, net.ErrClosed)

	mux.lock.Lock()
	require.Empty(t, mux.endpoints)
	mux.lock.Unlock()
}
