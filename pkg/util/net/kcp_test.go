// Copyright 2026 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package net

import (
	"bytes"
	"errors"
	"io"
	"net"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	kcp "github.com/xtaci/kcp-go/v5"
)

func TestKCPListenerAcceptErrorBackoff(t *testing.T) {
	l := &KCPListener{
		acceptCh: make(chan net.Conn, 1),
		done:     make(chan struct{}),
	}

	var calls atomic.Int32
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		l.runAcceptLoop(func() (*kcp.UDPSession, error) {
			calls.Add(1)
			return nil, errors.New("temporary accept error")
		})
	}()

	// With exponential backoff starting at 5ms (5ms -> 10ms -> 20ms -> 40ms -> 80ms),
	// in 50ms there should be only a handful of calls, not a busy-spin.
	time.Sleep(50 * time.Millisecond)
	count := calls.Load()
	require.GreaterOrEqual(t, count, int32(2))
	require.Less(t, count, int32(10), "accept loop should back off instead of busy-spinning")

	close(l.done)
	select {
	case <-loopDone:
	case <-time.After(time.Second):
		t.Fatal("runAcceptLoop did not exit promptly when done was closed")
	}
}

func TestNewKCPConnFromUDP(t *testing.T) {
	for _, connected := range []bool{true, false} {
		name := "loopback_roundtrip_connected_false"
		if connected {
			name = "loopback_roundtrip_connected_true"
		}
		t.Run(name, func(t *testing.T) {
			l, err := ListenKcp("127.0.0.1:0")
			require.NoError(t, err)
			defer l.Close()

			raddr, ok := l.Addr().(*net.UDPAddr)
			require.True(t, ok)

			var udpConn *net.UDPConn
			if connected {
				udpConn, err = net.DialUDP("udp", nil, raddr)
			} else {
				udpConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			}
			require.NoError(t, err)
			defer udpConn.Close()

			clientConn, err := NewKCPConnFromUDP(udpConn, connected, raddr.String())
			require.NoError(t, err)
			defer clientConn.Close()

			require.Equal(t, raddr.String(), clientConn.RemoteAddr().String())
			require.Equal(t, udpConn.LocalAddr().String(), clientConn.LocalAddr().String())

			type acceptResult struct {
				conn net.Conn
				err  error
			}
			acceptCh := make(chan acceptResult, 1)
			go func() {
				conn, acceptErr := l.Accept()
				acceptCh <- acceptResult{conn: conn, err: acceptErr}
			}()

			payload := bytes.Repeat([]byte("kcp-roundtrip-"), 586)[:8192]
			require.NoError(t, clientConn.SetDeadline(time.Now().Add(5*time.Second)))
			n, err := clientConn.Write(payload)
			require.NoError(t, err)
			require.Equal(t, len(payload), n)

			var res acceptResult
			select {
			case res = <-acceptCh:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for KCPListener.Accept")
			}
			require.NoError(t, res.err)
			serverConn := res.conn
			defer serverConn.Close()
			require.NoError(t, serverConn.SetDeadline(time.Now().Add(5*time.Second)))

			got := make([]byte, len(payload))
			_, err = io.ReadFull(serverConn, got)
			require.NoError(t, err)
			require.Equal(t, payload, got)

			ack := []byte("kcp-server-ack-payload")
			_, err = serverConn.Write(ack)
			require.NoError(t, err)

			gotAck := make([]byte, len(ack))
			_, err = io.ReadFull(clientConn, gotAck)
			require.NoError(t, err)
			require.Equal(t, ack, gotAck)

			require.NoError(t, clientConn.Close())
			err = clientConn.Close()
			require.ErrorIs(t, err, io.ErrClosedPipe)
		})
	}

	for _, connected := range []bool{true, false} {
		name := "ownConn_false_preserves_caller_UDPConn_connected_false"
		if connected {
			name = "ownConn_false_preserves_caller_UDPConn_connected_true"
		}
		t.Run(name, func(t *testing.T) {
			peerUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			require.NoError(t, err)
			defer peerUDP.Close()

			peerAddr, ok := peerUDP.LocalAddr().(*net.UDPAddr)
			require.True(t, ok)

			var udpConn *net.UDPConn
			if connected {
				udpConn, err = net.DialUDP("udp", nil, peerAddr)
			} else {
				udpConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			}
			require.NoError(t, err)
			closedByTest := false
			defer func() {
				if !closedByTest {
					_ = udpConn.Close()
				}
			}()

			kcpConn, err := NewKCPConnFromUDP(udpConn, connected, peerAddr.String())
			require.NoError(t, err)

			// ownConn=false must not close the caller-owned *net.UDPConn when the KCP session closes.
			require.NoError(t, kcpConn.Close())
			require.NoError(t, udpConn.SetReadDeadline(time.Now().Add(time.Second)))

			msg := []byte("still-open")
			if connected {
				_, err = udpConn.Write(msg)
			} else {
				_, err = udpConn.WriteToUDP(msg, peerAddr)
			}
			require.NoError(t, err)

			require.NoError(t, peerUDP.SetReadDeadline(time.Now().Add(2*time.Second)))
			buf := make([]byte, 64)
			n, _, err := peerUDP.ReadFromUDP(buf)
			require.NoError(t, err)
			require.Equal(t, msg, buf[:n])

			closedByTest = true
			require.NoError(t, udpConn.Close())
		})
	}

	t.Run("invalid_raddr_returns_error", func(t *testing.T) {
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		defer udpConn.Close()

		badAddrs := []string{"", ":0", "127.0.0.1:0", "127.0.0.1", "127.0.0.1:70000", "127.0.0.1:notaport", ":::invalid"}
		for _, badAddr := range badAddrs {
			conn, err := NewKCPConnFromUDP(udpConn, false, badAddr)
			require.Error(t, err, "expected error for raddr=%q", badAddr)
			require.Nil(t, conn)
		}
		require.NoError(t, udpConn.SetReadDeadline(time.Now().Add(time.Second)))
	})

	t.Run("nil_conn_returns_error_without_panic", func(t *testing.T) {
		var conn net.Conn
		var err error
		require.NotPanics(t, func() {
			conn, err = NewKCPConnFromUDP(nil, false, "127.0.0.1:12345")
		})
		require.ErrorContains(t, err, "nil")
		require.Nil(t, conn)
	})

	t.Run("ownConn_false_readLoop_clears_on_udpConn_close", func(t *testing.T) {
		countKCPReadLoops := func() int {
			var buf bytes.Buffer
			_ = pprof.Lookup("goroutine").WriteTo(&buf, 2)
			count := 0
			for stack := range strings.SplitSeq(buf.String(), "\n\n") {
				if strings.Contains(stack, "xtaci/kcp-go/v5.(*UDPSession).readLoop") {
					count++
				}
			}
			return count
		}

		peerUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		defer peerUDP.Close()

		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		defer udpConn.Close()

		baseLoops := countKCPReadLoops()
		kcpConn, err := NewKCPConnFromUDP(udpConn, false, peerUDP.LocalAddr().String())
		require.NoError(t, err)

		require.Eventually(t, func() bool {
			return countKCPReadLoops() == baseLoops+1
		}, 2*time.Second, 10*time.Millisecond)

		require.NoError(t, kcpConn.Close())
		// With ownConn=false, kcpConn.Close() leaves udpConn open so readLoop stays parked until udpConn.Close().
		time.Sleep(30 * time.Millisecond)
		require.GreaterOrEqual(t, countKCPReadLoops(), baseLoops+1)

		require.NoError(t, udpConn.Close())
		require.Eventually(t, func() bool {
			return countKCPReadLoops() == baseLoops
		}, 2*time.Second, 10*time.Millisecond)
	})
}

func TestKCPListenerCloseDrainsUnacceptedAndReleasesPort(t *testing.T) {
	t.Run("real_listener_drains_queued_and_releases_port", func(t *testing.T) {
		l, err := ListenKcp("127.0.0.1:0")
		require.NoError(t, err)
		closedListener := false
		defer func() {
			if !closedListener {
				_ = l.Close()
			}
		}()

		addr := l.Addr().String()
		raddr, ok := l.Addr().(*net.UDPAddr)
		require.True(t, ok)

		// Client 1: connected=true via net.DialUDP
		udp1, err := net.DialUDP("udp", nil, raddr)
		require.NoError(t, err)
		defer udp1.Close()
		kcp1, err := NewKCPConnFromUDP(udp1, true, addr)
		require.NoError(t, err)
		defer kcp1.Close()
		_, err = kcp1.Write([]byte("queued-session-1"))
		require.NoError(t, err)

		// Client 2: connected=false via net.ListenUDP (distinct local UDP port)
		udp2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		defer udp2.Close()
		kcp2, err := NewKCPConnFromUDP(udp2, false, addr)
		require.NoError(t, err)
		defer kcp2.Close()
		_, err = kcp2.Write([]byte("queued-session-2"))
		require.NoError(t, err)

		require.Eventually(t, func() bool {
			return len(l.acceptCh) == 2
		}, 3*time.Second, 10*time.Millisecond)

		require.NoError(t, l.Close())
		closedListener = true
		require.NoError(t, l.Close(), "second Close must be idempotent")

		require.Equal(t, 0, len(l.acceptCh))

		conn, err := l.Accept()
		require.Nil(t, conn)
		require.ErrorIs(t, err, ErrKCPListenerClosed)

		// UDP port must be released synchronously upon Close().
		l2, err := ListenKcp(addr)
		require.NoError(t, err)
		require.NoError(t, l2.Close())
	})

	t.Run("drains_and_closes_buffered_conns", func(t *testing.T) {
		stubLn := &stubNetListener{}
		l := &KCPListener{
			listener: stubLn,
			acceptCh: make(chan net.Conn, 4),
			done:     make(chan struct{}),
		}

		conns := []*closeTrackingConn{{}, {}, {}}
		for _, c := range conns {
			l.acceptCh <- c
		}

		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() {
				require.NoError(t, l.Close())
			})
		}
		wg.Wait()

		for i, c := range conns {
			require.True(t, c.closed.Load(), "buffered conn %d was not closed", i)
		}
		require.Equal(t, 0, len(l.acceptCh))
		require.Equal(t, int32(1), stubLn.closeCalls.Load())

		conn, err := l.Accept()
		require.Nil(t, conn)
		require.ErrorIs(t, err, ErrKCPListenerClosed)
	})
}

func TestListenKcpErrors(t *testing.T) {
	t.Run("invalid_address_returns_nil_listener", func(t *testing.T) {
		l, err := ListenKcp("invalid-no-port")
		require.Error(t, err)
		require.Nil(t, l)
	})

	t.Run("busy_port_returns_error", func(t *testing.T) {
		busyUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		defer busyUDP.Close()

		l, err := ListenKcp(busyUDP.LocalAddr().String())
		require.Error(t, err)
		require.Nil(t, l)
	})
}

func TestConnectedUDPConnWriteToAndReadFrom(t *testing.T) {
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer peer.Close()

	peerAddr, ok := peer.LocalAddr().(*net.UDPAddr)
	require.True(t, ok)

	rawConn, err := net.DialUDP("udp", nil, peerAddr)
	require.NoError(t, err)
	defer rawConn.Close()

	// Pre-connected UDP sockets reject raw WriteTo with an address.
	_, err = rawConn.WriteTo([]byte("fail"), peerAddr)
	require.Error(t, err)

	c := &ConnectedUDPConn{rawConn}
	payload := []byte("via-connected-wrapper")
	n, err := c.WriteTo(payload, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1})
	require.NoError(t, err)
	require.Equal(t, len(payload), n)

	require.NoError(t, peer.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	n, from, err := peer.ReadFromUDP(buf)
	require.NoError(t, err)
	require.Equal(t, payload, buf[:n])
	require.Equal(t, rawConn.LocalAddr().String(), from.String())

	pong := []byte("pong")
	_, err = peer.WriteToUDP(pong, from)
	require.NoError(t, err)

	require.NoError(t, c.SetReadDeadline(time.Now().Add(2*time.Second)))
	n, _, err = c.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, pong, buf[:n])
}

func TestKCPListenerConcurrentAcceptAndClose(t *testing.T) {
	l, err := ListenKcp("127.0.0.1:0")
	require.NoError(t, err)

	addr := l.Addr().String()
	raddr, ok := l.Addr().(*net.UDPAddr)
	require.True(t, ok)

	var acceptWG sync.WaitGroup
	for range 4 {
		acceptWG.Go(func() {
			for {
				conn, acceptErr := l.Accept()
				if acceptErr != nil {
					require.ErrorIs(t, acceptErr, ErrKCPListenerClosed)
					return
				}
				_ = conn.Close()
			}
		})
	}

	var clientWG sync.WaitGroup
	for range 2 {
		clientWG.Go(func() {
			udpConn, dialErr := net.DialUDP("udp", nil, raddr)
			if dialErr != nil {
				return
			}
			defer udpConn.Close()
			kcpConn, kcpErr := NewKCPConnFromUDP(udpConn, true, addr)
			if kcpErr != nil {
				return
			}
			defer kcpConn.Close()
			_, _ = kcpConn.Write([]byte("concurrent-ping"))
			time.Sleep(20 * time.Millisecond)
		})
	}

	time.Sleep(10 * time.Millisecond)

	var closeWG sync.WaitGroup
	for range 3 {
		closeWG.Go(func() {
			require.NoError(t, l.Close())
		})
	}

	doneCh := make(chan struct{})
	go func() {
		closeWG.Wait()
		acceptWG.Wait()
		clientWG.Wait()
		close(doneCh)
	}()

	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent Accept/Close goroutines did not exit promptly")
	}

	conn, err := l.Accept()
	require.Nil(t, conn)
	require.ErrorIs(t, err, ErrKCPListenerClosed)
}

type stubNetListener struct {
	closeCalls atomic.Int32
	closeErr   error
}

func (s *stubNetListener) Accept() (net.Conn, error) { return nil, errors.New("closed") }
func (s *stubNetListener) Close() error {
	s.closeCalls.Add(1)
	return s.closeErr
}
func (s *stubNetListener) Addr() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0} }

type closeTrackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestKCPListenerAcceptDoesNotReturnConnAfterClose(t *testing.T) {
	t.Run("post_dequeue_done_recheck_closes_conn", func(t *testing.T) {
		for range 50 {
			c := &closeTrackingConn{}
			l := &KCPListener{
				listener: &stubNetListener{},
				acceptCh: make(chan net.Conn, 1),
				done:     make(chan struct{}),
			}
			l.acceptCh <- c
			close(l.done)

			got, err := l.Accept()
			require.Nil(t, got)
			require.ErrorIs(t, err, ErrKCPListenerClosed)
			if len(l.acceptCh) == 0 {
				require.True(t, c.closed.Load(), "dequeued conn after done must be closed")
			}
		}
	})

	t.Run("close_propagates_listener_error", func(t *testing.T) {
		wantErr := errors.New("kcp socket close failure")
		stub := &stubNetListener{closeErr: wantErr}
		l := &KCPListener{
			listener: stub,
			acceptCh: make(chan net.Conn, 1),
			done:     make(chan struct{}),
		}
		require.ErrorIs(t, l.Close(), wantErr)
		require.ErrorIs(t, l.Close(), wantErr)
		require.Equal(t, int32(1), stub.closeCalls.Load())
	})

	t.Run("concurrent_accept_and_close_never_returns_conn_after_close", func(t *testing.T) {
		for range 30 {
			l, err := ListenKcp("127.0.0.1:0")
			require.NoError(t, err)

			raddr, ok := l.Addr().(*net.UDPAddr)
			require.True(t, ok)

			udpConn, err := net.DialUDP("udp", nil, raddr)
			require.NoError(t, err)
			kcpConn, err := NewKCPConnFromUDP(udpConn, true, raddr.String())
			require.NoError(t, err)
			_, err = kcpConn.Write([]byte("queued"))
			require.NoError(t, err)

			require.Eventually(t, func() bool {
				return len(l.acceptCh) == 1
			}, 2*time.Second, 5*time.Millisecond)

			var closedFinished atomic.Bool
			var returnedAfterClose atomic.Bool
			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Go(func() {
				<-start
				require.NoError(t, l.Close())
				closedFinished.Store(true)
			})
			wg.Go(func() {
				<-start
				conn, acceptErr := l.Accept()
				if acceptErr == nil && conn != nil {
					if closedFinished.Load() {
						returnedAfterClose.Store(true)
					}
					_ = conn.Close()
				}
			})
			close(start)
			wg.Wait()

			require.False(t, returnedAfterClose.Load(), "Accept returned conn after Close completed")
			conn, acceptErr := l.Accept()
			require.Nil(t, conn)
			require.ErrorIs(t, acceptErr, ErrKCPListenerClosed)

			_ = kcpConn.Close()
			_ = udpConn.Close()
		}
	})

	t.Run("handoff_drops_conn_when_acceptCh_full_and_done_closed", func(t *testing.T) {
		peerUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		defer peerUDP.Close()

		rawUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		defer rawUDP.Close()

		sess, err := kcp.NewConn4(1, peerUDP.LocalAddr(), nil, 10, 3, false, rawUDP)
		require.NoError(t, err)

		l := &KCPListener{
			acceptCh: make(chan net.Conn, 1),
			done:     make(chan struct{}),
		}
		l.acceptCh <- &closeTrackingConn{}
		close(l.done)

		var accepted atomic.Bool
		loopDone := make(chan struct{})
		go func() {
			defer close(loopDone)
			l.runAcceptLoop(func() (*kcp.UDPSession, error) {
				if !accepted.Swap(true) {
					return sess, nil
				}
				return nil, errors.New("closed")
			})
		}()

		select {
		case <-loopDone:
		case <-time.After(2 * time.Second):
			t.Fatal("runAcceptLoop did not exit")
		}

		// sess must have been closed when handoff returned false.
		_, writeErr := sess.Write([]byte("closed"))
		require.Error(t, writeErr)
	})
}
