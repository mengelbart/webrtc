// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package roq

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testTimeout = 5 * time.Second

func newSessionPair(t *testing.T, config SessionConfig) (*Session, *Session, *memConn, *memConn) {
	t.Helper()
	connA, connB := newMemConnPair()
	sessA, sessB := NewSession(connA, config), NewSession(connB, config)
	t.Cleanup(func() {
		assert.NoError(t, sessA.Close())
		assert.NoError(t, sessB.Close())
	})

	return sessA, sessB, connA, connB
}

func newSingleSession(t *testing.T) *Session {
	t.Helper()
	conn, peer := newMemConnPair()
	session := NewSession(conn, SessionConfig{})
	t.Cleanup(func() {
		assert.NoError(t, session.Close())
		assert.NoError(t, peer.CloseWithError(ErrorCodeNoError, ""))
	})

	return session
}

func readWithTimeout(t *testing.T, read func([]byte) (int, error)) []byte {
	t.Helper()
	type result struct {
		pkt []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		buf := make([]byte, 1500)
		n, err := read(buf)
		done <- result{buf[:n], err}
	}()
	select {
	case res := <-done:
		require.NoError(t, res.err)

		return res.pkt
	case <-time.After(testTimeout):
		require.FailNow(t, "read timed out")

		return nil
	}
}

func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	assert.Eventually(t, cond, testTimeout, time.Millisecond)
}

func TestSessionDatagram(t *testing.T) {
	sessA, sessB, _, _ := newSessionPair(t, SessionConfig{})
	flowA, err := sessA.NewFlow(7)
	require.NoError(t, err)
	flowB, err := sessB.NewFlow(7)
	require.NoError(t, err)
	assert.Equal(t, uint64(7), flowA.ID())
	assert.Equal(t, SendModeDatagram, flowA.SendMode())

	n, err := flowA.Write(testRTP(1))
	assert.NoError(t, err)
	assert.Equal(t, len(testRTP(1)), n)
	_, err = flowA.Write(testRTCP())
	assert.NoError(t, err)
	_, err = flowA.Write(testRTP(2))
	assert.NoError(t, err)

	assert.Equal(t, testRTCP(), readWithTimeout(t, flowB.ReadRTCP))
	assert.Equal(t, testRTP(1), readWithTimeout(t, flowB.ReadRTP))
	assert.Equal(t, testRTP(2), readWithTimeout(t, flowB.ReadRTP))

	_, err = flowA.Write(nil)
	assert.ErrorIs(t, err, ErrEmptyPacket)
	_, err = flowA.Write(make([]byte, 1500))
	assert.ErrorIs(t, err, errSendDatagram)
}

func TestSessionStream(t *testing.T) {
	sessA, sessB, connA, _ := newSessionPair(t, SessionConfig{})
	flowA, err := sessA.NewFlow(300)
	require.NoError(t, err)
	flowB, err := sessB.NewFlow(300)
	require.NoError(t, err)
	assert.ErrorIs(t, flowA.SetSendMode(SendMode(9)), ErrInvalidSendMode)
	require.NoError(t, flowA.SetSendMode(SendModeStream))
	assert.Equal(t, SendModeStream, flowA.SendMode())

	large := testRTP(3, bytes.Repeat([]byte{0x55}, 5000)...)
	go func() {
		for _, pkt := range [][]byte{testRTP(1), testRTCP(), large} {
			_, writeErr := flowA.Write(pkt)
			assert.NoError(t, writeErr)
		}
	}()
	assert.Equal(t, testRTP(1), readWithTimeout(t, flowB.ReadRTP))
	assert.Equal(t, testRTCP(), readWithTimeout(t, flowB.ReadRTCP))
	buf := make([]byte, 6000)
	n, err := flowB.ReadRTP(buf)
	assert.NoError(t, err)
	assert.Equal(t, large, buf[:n])

	connA.mu.Lock()
	streams := append([]*memSendStream(nil), connA.sentStream...)
	connA.mu.Unlock()
	require.Len(t, streams, 1)
	assert.False(t, streams[0].isClosed())

	require.NoError(t, flowA.SetSendMode(SendModeStream))
	require.NoError(t, flowA.SetSendMode(SendModeDatagram))
	assert.True(t, streams[0].isClosed())
	_, err = flowA.Write(testRTP(4))
	assert.NoError(t, err)
	assert.Equal(t, testRTP(4), readWithTimeout(t, flowB.ReadRTP))
}

func TestSessionShortBuffer(t *testing.T) {
	sessA, sessB, _, _ := newSessionPair(t, SessionConfig{})
	flowA, err := sessA.NewFlow(1)
	require.NoError(t, err)
	flowB, err := sessB.NewFlow(1)
	require.NoError(t, err)
	_, err = flowA.Write(testRTP(1))
	require.NoError(t, err)
	_, err = flowA.Write(testRTP(2))
	require.NoError(t, err)

	eventually(t, func() bool { return len(flowB.rtp) == 2 })
	_, err = flowB.ReadRTP(make([]byte, 4))
	assert.ErrorIs(t, err, io.ErrShortBuffer)
	assert.Equal(t, testRTP(2), readWithTimeout(t, flowB.ReadRTP))
}

func TestSessionFlowExists(t *testing.T) {
	sessA := newSingleSession(t)
	_, err := sessA.NewFlow(1)
	require.NoError(t, err)
	_, err = sessA.NewFlow(1)
	assert.ErrorIs(t, err, ErrFlowExists)
	_, err = sessA.NewFlow(MaxVarint + 1)
	assert.ErrorIs(t, err, ErrVarintTooLarge)
}

func TestSessionUnknownFlowRejected(t *testing.T) {
	sessA, sessB, connA, connB := newSessionPair(t, SessionConfig{})
	flowA, err := sessA.NewFlow(9)
	require.NoError(t, err)
	flowB, err := sessB.NewFlow(10)
	require.NoError(t, err)

	_, err = flowA.Write(testRTP(1))
	require.NoError(t, err)
	require.NoError(t, flowA.SetSendMode(SendModeStream))
	_, err = flowA.Write(testRTP(2))
	assert.NoError(t, err)

	eventually(t, func() bool { return len(connB.receivedStreams()) == 1 })
	recv := connB.receivedStreams()[0]
	eventually(t, func() bool {
		canceled, _ := recv.cancelState()

		return canceled
	})
	_, code := recv.cancelState()
	assert.Equal(t, ErrorCodeUnknownFlowID, code)
	assert.Empty(t, flowB.rtp)

	_, err = flowA.Write(testRTP(3))
	assert.ErrorIs(t, err, errStopSending)
	connA.mu.Lock()
	send := connA.sentStream[0]
	connA.mu.Unlock()
	send.mu.Lock()
	assert.True(t, send.reset)
	send.mu.Unlock()

	_, err = flowA.Write(testRTP(4))
	assert.NoError(t, err, "write opens a new stream after a failure")
	connA.mu.Lock()
	assert.Len(t, connA.sentStream, 2)
	connA.mu.Unlock()
}

func TestSessionAcceptFlow(t *testing.T) {
	sessA, sessB, _, _ := newSessionPair(t, SessionConfig{MaxPendingFlows: 2})
	var flowsA []*Flow
	for id := range uint64(3) {
		flow, err := sessA.NewFlow(id)
		require.NoError(t, err)
		flowsA = append(flowsA, flow)
		_, err = flow.Write(testRTP(byte(id)))
		require.NoError(t, err)
	}
	_, err := flowsA[0].Write(testRTCP())
	require.NoError(t, err)
	eventually(t, func() bool {
		sessB.mu.Lock()
		defer sessB.mu.Unlock()

		return len(sessB.pending) == 2 && len(sessB.pending[0].rtcp) == 1
	})

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	flow0, err := sessB.AcceptFlow(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), flow0.ID())
	assert.Equal(t, testRTP(0), readWithTimeout(t, flow0.ReadRTP))

	flow1, err := sessB.NewFlow(1)
	require.NoError(t, err, "NewFlow claims a pending flow")
	assert.Equal(t, testRTP(1), readWithTimeout(t, flow1.ReadRTP))
	_, err = sessB.NewFlow(1)
	assert.ErrorIs(t, err, ErrFlowExists)

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer shortCancel()
	_, err = sessB.AcceptFlow(shortCtx)
	assert.ErrorIs(t, err, context.DeadlineExceeded, "flow 2 exceeded MaxPendingFlows")

	go func() {
		flow, writeErr := sessA.NewFlow(3)
		assert.NoError(t, writeErr)
		assert.NoError(t, flow.SetSendMode(SendModeStream))
		_, writeErr = flow.Write(testRTCP())
		assert.NoError(t, writeErr)
	}()
	flow3, err := sessB.AcceptFlow(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(3), flow3.ID())
	assert.Equal(t, testRTCP(), readWithTimeout(t, flow3.ReadRTCP))
}

func TestSessionInvalidPackets(t *testing.T) {
	sessA, sessB, connA, connB := newSessionPair(t, SessionConfig{MaxPacketSize: 100})
	flowB, err := sessB.NewFlow(1)
	require.NoError(t, err)
	_, err = sessA.NewFlow(1)
	require.NoError(t, err)

	for _, datagram := range [][]byte{{}, {0x40}, {0x01}, {0x01, 0x00, 0x00}} {
		require.NoError(t, connA.SendDatagram(datagram))
	}
	require.NoError(t, connA.SendDatagram(append([]byte{0x01}, testRTP(1)...)))
	assert.Equal(t, testRTP(1), readWithTimeout(t, flowB.ReadRTP))

	for i, input := range [][]byte{
		{0x01, 0x04, 0x00, 0x00, 0x00, 0x00},
		{0x01, 0x00},
		{0x01, 0x40, 0x65},
		{0x80, 0x00},
	} {
		writer := connA.openRaw()
		go func() {
			_, _ = writer.Write(input)
			_ = writer.Close()
		}()
		eventually(t, func() bool { return len(connB.receivedStreams()) == i+1 })
		stream := connB.receivedStreams()[i]
		eventually(t, func() bool {
			canceled, _ := stream.cancelState()

			return canceled
		})
		_, code := stream.cancelState()
		assert.Equal(t, ErrorCodePacketError, code, "input %x", input)
	}

	writer := connA.openRaw()
	go func() {
		_, _ = writer.Write([]byte{0x01})
		_ = writer.Close()
	}()
	eventually(t, func() bool { return len(connB.receivedStreams()) == 5 })
	assert.Empty(t, flowB.rtp)
	assert.Empty(t, flowB.rtcp)
}

func TestSessionStreamBackpressure(t *testing.T) {
	sessA, sessB, _, _ := newSessionPair(t, SessionConfig{ReceiveQueueSize: 1})
	flowA, err := sessA.NewFlow(1)
	require.NoError(t, err)
	flowB, err := sessB.NewFlow(1)
	require.NoError(t, err)
	require.NoError(t, flowA.SetSendMode(SendModeStream))

	go func() {
		for i := range 20 {
			_, writeErr := flowA.Write(testRTP(byte(i)))
			assert.NoError(t, writeErr)
		}
	}()
	for i := range 20 {
		assert.Equal(t, testRTP(byte(i)), readWithTimeout(t, flowB.ReadRTP))
	}
}

func TestSessionDatagramQueueFull(t *testing.T) {
	sessA, sessB, _, _ := newSessionPair(t, SessionConfig{ReceiveQueueSize: 2})
	flowA, err := sessA.NewFlow(1)
	require.NoError(t, err)
	flowB, err := sessB.NewFlow(1)
	require.NoError(t, err)
	for i := range 5 {
		_, err = flowA.Write(testRTP(byte(i)))
		require.NoError(t, err)
	}
	_, err = flowA.Write(testRTCP())
	require.NoError(t, err)
	assert.Equal(t, testRTCP(), readWithTimeout(t, flowB.ReadRTCP))
	assert.Equal(t, testRTP(0), readWithTimeout(t, flowB.ReadRTP))
	assert.Equal(t, testRTP(1), readWithTimeout(t, flowB.ReadRTP))
	assert.Empty(t, flowB.rtp)
}

func TestFlowReadDeadline(t *testing.T) {
	sessB := newSingleSession(t)
	flowB, err := sessB.NewFlow(1)
	require.NoError(t, err)
	require.NoError(t, flowB.SetReadDeadline(time.Now().Add(10*time.Millisecond)))
	_, err = flowB.ReadRTP(make([]byte, 100))
	assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
	_, err = flowB.ReadRTCP(make([]byte, 100))
	assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, flowB.SetReadDeadline(time.Time{}))
}

func TestFlowClose(t *testing.T) {
	sessA, sessB, _, connB := newSessionPair(t, SessionConfig{MaxPendingFlows: 1})
	flowA, err := sessA.NewFlow(1)
	require.NoError(t, err)
	flowB, err := sessB.NewFlow(1)
	require.NoError(t, err)
	require.NoError(t, flowA.SetSendMode(SendModeStream))
	_, err = flowA.Write(testRTP(1))
	require.NoError(t, err)
	assert.Equal(t, testRTP(1), readWithTimeout(t, flowB.ReadRTP))

	readErr := make(chan error, 1)
	go func() {
		_, rErr := flowB.ReadRTP(make([]byte, 100))
		readErr <- rErr
	}()
	require.NoError(t, flowB.Close())
	require.NoError(t, flowB.Close())
	select {
	case err = <-readErr:
		assert.ErrorIs(t, err, io.EOF)
	case <-time.After(testTimeout):
		assert.Fail(t, "read not unblocked by Close")
	}
	_, err = flowB.ReadRTCP(make([]byte, 100))
	assert.ErrorIs(t, err, io.EOF)
	_, err = flowB.Write(testRTP(2))
	assert.ErrorIs(t, err, ErrFlowClosed)

	canceled, code := connB.receivedStreams()[0].cancelState()
	assert.True(t, canceled)
	assert.Equal(t, ErrorCodeNoError, code)

	require.NoError(t, flowA.SetSendMode(SendModeDatagram))
	_, err = flowA.Write(testRTP(3))
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	reopened, err := sessB.AcceptFlow(ctx)
	require.NoError(t, err, "a closed flow identifier is treated as unknown")
	assert.Equal(t, testRTP(3), readWithTimeout(t, reopened.ReadRTP))
}

func TestSessionClose(t *testing.T) {
	connA, connB := newMemConnPair()
	sessA, sessB := NewSession(connA, SessionConfig{}), NewSession(connB, SessionConfig{})
	defer func() { assert.NoError(t, sessB.Close()) }()

	flowA, err := sessA.NewFlow(1)
	require.NoError(t, err)
	require.NoError(t, flowA.SetSendMode(SendModeStream))
	flowB, err := sessB.NewFlow(1)
	require.NoError(t, err)
	_, err = flowA.Write(testRTP(1))
	require.NoError(t, err)
	assert.Equal(t, testRTP(1), readWithTimeout(t, flowB.ReadRTP))
	assert.NoError(t, sessA.Err())

	acceptErr := make(chan error, 1)
	go func() {
		_, acceptErr2 := sessA.AcceptFlow(context.Background())
		acceptErr <- acceptErr2
	}()

	require.NoError(t, sessA.CloseWithError(ErrorCodeExpectationUnmet, "test"))
	require.NoError(t, sessA.Close())
	closed, code := connA.closeState()
	assert.True(t, closed)
	assert.Equal(t, ErrorCodeExpectationUnmet, code)
	assert.ErrorIs(t, sessA.Err(), ErrSessionClosed)
	assert.ErrorIs(t, <-acceptErr, ErrSessionClosed)

	_, err = flowA.Write(testRTP(2))
	assert.ErrorIs(t, err, ErrFlowClosed)
	_, err = flowA.ReadRTP(make([]byte, 100))
	assert.ErrorIs(t, err, io.EOF)
	_, err = sessA.NewFlow(2)
	assert.ErrorIs(t, err, ErrSessionClosed)
	assert.NoError(t, flowA.Close())
}

func TestSessionConnFailure(t *testing.T) {
	connA, connB := newMemConnPair()
	sessA := NewSession(connA, SessionConfig{})
	flowA, err := sessA.NewFlow(1)
	require.NoError(t, err)

	require.NoError(t, connA.CloseWithError(ErrorCodeNoError, ""))
	_, err = flowA.ReadRTP(make([]byte, 100))
	assert.ErrorIs(t, err, io.EOF)
	eventually(t, func() bool { return sessA.Err() != nil })
	assert.ErrorIs(t, sessA.Err(), errConnClosed)
	_, err = sessA.AcceptFlow(context.Background())
	assert.ErrorIs(t, err, errConnClosed)
	assert.NoError(t, sessA.Close())
	assert.NoError(t, connB.CloseWithError(ErrorCodeNoError, ""))
}

func TestSessionCloseUnblocksStreamOpen(t *testing.T) {
	connA, connB := newMemConnPair()
	connB.streams = make(chan *memReceiveStream)
	sessA := NewSession(connA, SessionConfig{})
	flowA, err := sessA.NewFlow(1)
	require.NoError(t, err)
	require.NoError(t, flowA.SetSendMode(SendModeStream))

	writeErr := make(chan error, 1)
	go func() {
		_, err := flowA.Write(testRTP(1))
		writeErr <- err
	}()
	time.Sleep(10 * time.Millisecond)
	require.NoError(t, flowA.Close())
	assert.ErrorIs(t, <-writeErr, context.Canceled)
	assert.NoError(t, sessA.Close())
}
