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
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fatedier/golib/pool"
	"github.com/stretchr/testify/require"
)

func TestFakeUDPConnPutPacketAndCloseRace(t *testing.T) {
	laddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1000}
	raddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2000}

	for range 50 {
		fc := NewFakeUDPConn(nil, laddr, raddr)
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				buf := pool.GetBuf(16)
				fc.putPacket(buf)
			})
		}
		wg.Go(func() {
			_ = fc.Close()
		})
		wg.Wait()
	}
}

func TestUDPListenerAndFakeUDPConnLifecycle(t *testing.T) {
	ln, err := ListenUDP("127.0.0.1", 0)
	require.NoError(t, err)
	defer ln.Close()

	listenUDPAddr, ok := ln.Addr().(*net.UDPAddr)
	require.True(t, ok)
	require.NotZero(t, listenUDPAddr.Port)

	client1, err := net.DialUDP("udp", nil, listenUDPAddr)
	require.NoError(t, err)
	defer client1.Close()

	// Send two packets from client1; only one FakeUDPConn should be accepted,
	// and both packets should be readable in order on that connection.
	_, err = client1.Write([]byte("pkt-1"))
	require.NoError(t, err)
	_, err = client1.Write([]byte("pkt-2"))
	require.NoError(t, err)

	serverConn, err := ln.Accept()
	require.NoError(t, err)
	defer serverConn.Close()

	fc, ok := serverConn.(*FakeUDPConn)
	require.True(t, ok)
	require.True(t, fc.IsAccepted())
	require.False(t, fc.IsClosed())
	require.Equal(t, ln.Addr(), fc.LocalAddr())
	require.Equal(t, client1.LocalAddr().String(), fc.RemoteAddr().String())
	require.NoError(t, fc.SetDeadline(time.Now().Add(time.Second)))
	require.NoError(t, fc.SetReadDeadline(time.Now().Add(time.Second)))
	require.NoError(t, fc.SetWriteDeadline(time.Now().Add(time.Second)))

	buf := make([]byte, 32)
	n, err := serverConn.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "pkt-1", string(buf[:n]))

	n, err = serverConn.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "pkt-2", string(buf[:n]))

	// Reply via FakeUDPConn.Write back to client1.
	n, err = serverConn.Write([]byte("reply-from-conn"))
	require.NoError(t, err)
	require.Equal(t, len("reply-from-conn"), n)

	require.NoError(t, client1.SetReadDeadline(time.Now().Add(2*time.Second)))
	n, err = client1.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "reply-from-conn", string(buf[:n]))

	// Reply via UDPListener.WriteMsg directly to client1.
	client1Addr, err := net.ResolveUDPAddr("udp", client1.LocalAddr().String())
	require.NoError(t, err)
	require.NoError(t, ln.WriteMsg([]byte("reply-from-listener"), client1Addr))

	n, err = client1.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "reply-from-listener", string(buf[:n]))

	// Closing FakeUDPConn removes it from active flows; subsequent Read returns EOF
	// and Write returns an error.
	require.NoError(t, serverConn.Close())
	require.True(t, fc.IsClosed())
	_, err = serverConn.Read(buf)
	require.ErrorIs(t, err, io.EOF)
	_, err = serverConn.Write([]byte("after-close"))
	require.Error(t, err)

	// Sending a new packet from client1 after its FakeUDPConn closed creates a new FakeUDPConn.
	_, err = client1.Write([]byte("pkt-after-reopen"))
	require.NoError(t, err)

	serverConn2, err := ln.Accept()
	require.NoError(t, err)
	defer serverConn2.Close()
	n, err = serverConn2.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "pkt-after-reopen", string(buf[:n]))

	// Closing the UDPListener is idempotent, unblocks Accept, and rejects WriteMsg.
	require.NoError(t, ln.Close())
	require.NoError(t, ln.Close())
	_, err = ln.Accept()
	require.Error(t, err)
	require.Error(t, ln.WriteMsg([]byte("closed"), client1Addr))
}

func TestFakeUDPConnReadPreservesUnreadBytes(t *testing.T) {
	fc := NewFakeUDPConn(nil, &net.UDPAddr{}, &net.UDPAddr{})
	defer fc.Close()

	payload1 := []byte("0123456789ABCDE")
	buf1 := pool.GetBuf(len(payload1))
	copy(buf1, payload1)
	fc.putPacket(buf1)

	readBuf := make([]byte, 5)
	n, err := fc.Read(readBuf)
	require.NoError(t, err)
	require.Equal(t, 5, n)
	require.Equal(t, "01234", string(readBuf[:n]))

	n, err = fc.Read(readBuf)
	require.NoError(t, err)
	require.Equal(t, 5, n)
	require.Equal(t, "56789", string(readBuf[:n]))

	n, err = fc.Read(readBuf)
	require.NoError(t, err)
	require.Equal(t, 5, n)
	require.Equal(t, "ABCDE", string(readBuf[:n]))

	// Second packet read with larger buffer than remainder
	payload2 := []byte("XYZ1234")
	buf2 := pool.GetBuf(len(payload2))
	copy(buf2, payload2)
	fc.putPacket(buf2)

	n, err = fc.Read(readBuf[:4])
	require.NoError(t, err)
	require.Equal(t, 4, n)
	require.Equal(t, "XYZ1", string(readBuf[:n]))

	largeBuf := make([]byte, 20)
	n, err = fc.Read(largeBuf)
	require.NoError(t, err)
	require.Equal(t, 3, n)
	require.Equal(t, "234", string(largeBuf[:n]))
}

func TestUDPListenerWriteLoopRecoversFromTransientError(t *testing.T) {
	ln, err := ListenUDP("127.0.0.1", 0)
	require.NoError(t, err)
	defer ln.Close()

	listenUDPAddr := ln.Addr().(*net.UDPAddr)

	client, err := net.DialUDP("udp", nil, listenUDPAddr)
	require.NoError(t, err)
	defer client.Close()

	clientAddr, err := net.ResolveUDPAddr("udp", client.LocalAddr().String())
	require.NoError(t, err)

	// Send an oversized packet (>65535 bytes) which causes a transient EMSGSIZE write error
	oversized := make([]byte, 70000)
	err = ln.WriteMsg(oversized, clientAddr)
	require.NoError(t, err) // WriteMsg enqueues to writeCh

	// Give the write loop a moment to encounter the EMSGSIZE error and continue
	time.Sleep(50 * time.Millisecond)

	// Send a normal valid packet
	validMsg := []byte("survived-transient-error")
	require.NoError(t, ln.WriteMsg(validMsg, clientAddr))

	// The client should successfully receive the valid packet
	require.NoError(t, client.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	n, err := client.Read(buf)
	require.NoError(t, err)
	require.Equal(t, string(validMsg), string(buf[:n]))
}

type noopUDPTestConn struct{}

func (noopUDPTestConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (noopUDPTestConn) Write(b []byte) (int, error)      { return len(b), nil }
func (noopUDPTestConn) Close() error                     { return nil }
func (noopUDPTestConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (noopUDPTestConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (noopUDPTestConn) SetDeadline(time.Time) error      { return nil }
func (noopUDPTestConn) SetReadDeadline(time.Time) error  { return nil }
func (noopUDPTestConn) SetWriteDeadline(time.Time) error { return nil }

func TestUDPListenerNilAndIdempotentClose(t *testing.T) {
	raddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}

	var nilLn *UDPListener
	require.NotPanics(t, func() {
		require.NoError(t, nilLn.Close())
		require.Nil(t, nilLn.Addr())
		_, acceptErr := nilLn.Accept()
		require.Error(t, acceptErr)
		require.Error(t, nilLn.WriteMsg([]byte("nil"), raddr))
	})

	nilListenerConn := NewFakeUDPConn(nil, nil, raddr)
	defer func() { _ = nilListenerConn.Close() }()
	_, err := nilListenerConn.Write([]byte("nil-listener"))
	require.Error(t, err)

	ln, err := ListenUDP("127.0.0.1", 0)
	require.NoError(t, err)

	require.NoError(t, ln.Close())
	require.NoError(t, ln.Close())

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if closeErr := ln.Close(); closeErr != nil {
				t.Errorf("concurrent Close() failed: %v", closeErr)
			}
		})
	}
	wg.Wait()

	acceptDone := make(chan error, 1)
	go func() {
		_, acceptErr := ln.Accept()
		acceptDone <- acceptErr
	}()
	select {
	case acceptErr := <-acceptDone:
		require.Error(t, acceptErr)
	case <-time.After(2 * time.Second):
		t.Fatal("Accept() did not return after Close()")
	}

	require.Error(t, ln.WriteMsg([]byte("after-close"), raddr))
}

func TestFakeUDPConnCloseDoesNotEvictNewerConn(t *testing.T) {
	ln, err := ListenUDP("127.0.0.1", 0)
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	raddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 45678}
	key := raddr.String()

	fc1 := NewFakeUDPConn(ln, ln.Addr(), raddr)
	fc2 := NewFakeUDPConn(ln, ln.Addr(), raddr)

	ln.mu.Lock()
	ln.fakeConns[key] = fc2
	ln.mu.Unlock()

	require.NoError(t, fc1.Close())

	ln.mu.Lock()
	current, exists := ln.fakeConns[key]
	ln.mu.Unlock()
	require.True(t, exists)
	require.Same(t, fc2, current)

	require.NoError(t, fc2.Close())

	ln.mu.Lock()
	_, exists = ln.fakeConns[key]
	ln.mu.Unlock()
	require.False(t, exists)
}

func TestUDPListenerPacketFloodConcurrentClose(t *testing.T) {
	const (
		iterations = 15
		numClients = 6
	)
	payload := []byte("udp-listener-flood")

	t.Run("with_accept_and_echo_drain", func(t *testing.T) {
		for range iterations {
			ln, err := ListenUDP("127.0.0.1", 0)
			require.NoError(t, err)
			listenAddr := ln.Addr().(*net.UDPAddr)

			firstAccepted := make(chan struct{})
			var firstOnce sync.Once
			var acceptWg sync.WaitGroup
			var handlerWg sync.WaitGroup
			acceptWg.Go(func() {
				for {
					conn, acceptErr := ln.Accept()
					if acceptErr != nil {
						return
					}
					firstOnce.Do(func() { close(firstAccepted) })
					handlerWg.Go(func() {
						defer func() { _ = conn.Close() }()
						buf := make([]byte, 256)
						for {
							n, readErr := conn.Read(buf)
							if readErr != nil {
								return
							}
							if _, writeErr := conn.Write(buf[:n]); writeErr != nil {
								return
							}
						}
					})
				}
			})

			stopClients := make(chan struct{})
			var startedWg sync.WaitGroup
			var clientWg sync.WaitGroup
			for range numClients {
				startedWg.Add(1)
				clientWg.Go(func() {
					client, dialErr := net.DialUDP("udp", nil, listenAddr)
					if dialErr != nil {
						startedWg.Done()
						t.Errorf("DialUDP failed: %v", dialErr)
						return
					}
					defer func() { _ = client.Close() }()

					_, writeErr := client.Write(payload)
					startedWg.Done()
					if writeErr != nil {
						return
					}
					for {
						select {
						case <-stopClients:
							return
						default:
						}
						if _, err := client.Write(payload); err != nil {
							return
						}
					}
				})
			}

			startedWg.Wait()
			select {
			case <-firstAccepted:
			case <-time.After(2 * time.Second):
				close(stopClients)
				_ = ln.Close()
				clientWg.Wait()
				acceptWg.Wait()
				handlerWg.Wait()
				t.Fatal("timed out waiting for first UDP connection accept")
			}

			time.Sleep(time.Millisecond)

			var closeWg sync.WaitGroup
			for range 2 {
				closeWg.Go(func() {
					if closeErr := ln.Close(); closeErr != nil {
						t.Errorf("Close() failed: %v", closeErr)
					}
				})
			}

			done := make(chan struct{})
			go func() {
				closeWg.Wait()
				close(stopClients)
				clientWg.Wait()
				acceptWg.Wait()
				handlerWg.Wait()
				close(done)
			}()

			select {
			case <-done:
			case <-time.After(3 * time.Second):
				close(stopClients)
				t.Fatal("UDPListener Close() or handlers deadlocked under packet flood")
			}
		}
	})

	t.Run("without_accept_drain", func(t *testing.T) {
		for range iterations {
			ln, err := ListenUDP("127.0.0.1", 0)
			require.NoError(t, err)
			listenAddr := ln.Addr().(*net.UDPAddr)

			stopClients := make(chan struct{})
			var startedWg sync.WaitGroup
			var clientWg sync.WaitGroup
			for range numClients {
				startedWg.Add(1)
				clientWg.Go(func() {
					client, dialErr := net.DialUDP("udp", nil, listenAddr)
					if dialErr != nil {
						startedWg.Done()
						t.Errorf("DialUDP failed: %v", dialErr)
						return
					}
					defer func() { _ = client.Close() }()

					_, writeErr := client.Write(payload)
					startedWg.Done()
					if writeErr != nil {
						return
					}
					for {
						select {
						case <-stopClients:
							return
						default:
						}
						if _, err := client.Write(payload); err != nil {
							return
						}
					}
				})
			}

			startedWg.Wait()
			time.Sleep(2 * time.Millisecond)

			var closeWg sync.WaitGroup
			for range 2 {
				closeWg.Go(func() {
					if closeErr := ln.Close(); closeErr != nil {
						t.Errorf("Close() failed: %v", closeErr)
					}
				})
			}

			done := make(chan struct{})
			go func() {
				closeWg.Wait()
				close(stopClients)
				clientWg.Wait()
				close(done)
			}()

			select {
			case <-done:
			case <-time.After(3 * time.Second):
				close(stopClients)
				t.Fatal("UDPListener Close() deadlocked with unaccepted connections")
			}

			require.Error(t, ln.WriteMsg([]byte("after-close"), listenAddr))
		}
	})
}

func TestUDPListenerAcceptChFullConcurrentClose(t *testing.T) {
	ln, err := ListenUDP("127.0.0.1", 0)
	require.NoError(t, err)
	listenAddr := ln.Addr().(*net.UDPAddr)

	for range cap(ln.acceptCh) {
		ln.acceptCh <- noopUDPTestConn{}
	}

	stopClients := make(chan struct{})
	var startedWg sync.WaitGroup
	var clientWg sync.WaitGroup
	for range 4 {
		startedWg.Add(1)
		clientWg.Go(func() {
			client, dialErr := net.DialUDP("udp", nil, listenAddr)
			if dialErr != nil {
				startedWg.Done()
				t.Errorf("DialUDP failed: %v", dialErr)
				return
			}
			defer func() { _ = client.Close() }()

			_, writeErr := client.Write([]byte("full-accept-ch"))
			startedWg.Done()
			if writeErr != nil {
				return
			}
			for {
				select {
				case <-stopClients:
					return
				default:
				}
				if _, err := client.Write([]byte("full-accept-ch")); err != nil {
					return
				}
			}
		})
	}

	startedWg.Wait()
	time.Sleep(2 * time.Millisecond)

	done := make(chan error, 1)
	go func() {
		done <- ln.Close()
	}()

	select {
	case closeErr := <-done:
		require.NoError(t, closeErr)
	case <-time.After(3 * time.Second):
		close(stopClients)
		t.Fatal("Close() deadlocked when acceptCh was full")
	}

	close(stopClients)
	clientWg.Wait()
}

func TestUDPListenerWriteChAndFakeConnWriteConcurrentClose(t *testing.T) {
	t.Run("FakeUDPConn_Write_and_WriteMsg_concurrent_with_Close", func(t *testing.T) {
		for range 15 {
			ln, err := ListenUDP("127.0.0.1", 0)
			require.NoError(t, err)
			listenAddr := ln.Addr().(*net.UDPAddr)

			client, err := net.DialUDP("udp", nil, listenAddr)
			require.NoError(t, err)
			clientAddr := client.LocalAddr().(*net.UDPAddr)

			_, err = client.Write([]byte("init"))
			require.NoError(t, err)

			serverConn, err := ln.Accept()
			require.NoError(t, err)

			var wroteAny atomic.Bool
			var writerWg sync.WaitGroup
			for range 4 {
				writerWg.Go(func() {
					for {
						if _, writeErr := serverConn.Write([]byte("conn-reply")); writeErr != nil {
							return
						}
						wroteAny.Store(true)
					}
				})
			}
			for range 2 {
				writerWg.Go(func() {
					for {
						if writeErr := ln.WriteMsg([]byte("listener-reply"), clientAddr); writeErr != nil {
							return
						}
						wroteAny.Store(true)
					}
				})
			}

			deadline := time.Now().Add(time.Second)
			for !wroteAny.Load() && time.Now().Before(deadline) {
				time.Sleep(100 * time.Microsecond)
			}

			var closeWg sync.WaitGroup
			for range 2 {
				closeWg.Go(func() {
					if closeErr := ln.Close(); closeErr != nil {
						t.Errorf("Close() failed: %v", closeErr)
					}
				})
			}

			done := make(chan struct{})
			go func() {
				closeWg.Wait()
				writerWg.Wait()
				close(done)
			}()

			select {
			case <-done:
			case <-time.After(3 * time.Second):
				_ = client.Close()
				t.Fatal("writers or Close() deadlocked")
			}

			_, writeErr := serverConn.Write([]byte("after-close"))
			require.Error(t, writeErr)
			require.Error(t, ln.WriteMsg([]byte("after-close"), clientAddr))
			_ = client.Close()
		}
	})

	t.Run("saturated_writeCh_unblocks_on_Close", func(t *testing.T) {
		sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		defer func() { _ = sink.Close() }()
		sinkAddr := sink.LocalAddr().(*net.UDPAddr)

		for range 10 {
			ln, err := ListenUDP("127.0.0.1", 0)
			require.NoError(t, err)

			var writerWg sync.WaitGroup
			for range 8 {
				writerWg.Go(func() {
					for range 300 {
						if writeErr := ln.WriteMsg([]byte("burst"), sinkAddr); writeErr != nil {
							return
						}
					}
				})
			}

			time.Sleep(500 * time.Microsecond)
			closeDone := make(chan error, 1)
			go func() {
				closeDone <- ln.Close()
			}()

			select {
			case closeErr := <-closeDone:
				require.NoError(t, closeErr)
			case <-time.After(3 * time.Second):
				t.Fatal("Close() deadlocked with saturated writeCh")
			}

			writersDone := make(chan struct{})
			go func() {
				writerWg.Wait()
				close(writersDone)
			}()

			select {
			case <-writersDone:
			case <-time.After(3 * time.Second):
				t.Fatal("WriteMsg callers deadlocked after Close() with saturated writeCh")
			}

			require.Error(t, ln.WriteMsg([]byte("after-close"), sinkAddr))
		}
	})
}

func TestFakeUDPConnReadZeroLengthAndCloseDrainsPackets(t *testing.T) {
	fc := NewFakeUDPConn(nil, &net.UDPAddr{}, &net.UDPAddr{})

	// Open connection with zero-length read returns (0, nil).
	n, err := fc.Read([]byte{})
	require.NoError(t, err)
	require.Equal(t, 0, n)

	// Enqueue unread packets from pool; Close() must drain them without panic/race.
	for range 5 {
		pkt := pool.GetBuf(16)
		copy(pkt, "unread-packet")
		fc.putPacket(pkt)
	}
	require.Len(t, fc.packets, 5)

	require.NoError(t, fc.Close())
	require.Len(t, fc.packets, 0)

	// Closed connection with zero-length read returns io.EOF.
	n, err = fc.Read([]byte{})
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, 0, n)
}

func TestListenUDPErrorPathsAndAcceptCloseRace(t *testing.T) {
	t.Run("invalid bind address", func(t *testing.T) {
		ln, err := ListenUDP("127.0.0.1", -1)
		require.Error(t, err)
		require.Nil(t, ln)

		ln, err = ListenUDP("invalid host name [", 0)
		require.Error(t, err)
		require.Nil(t, ln)
	})

	t.Run("busy UDP port", func(t *testing.T) {
		busy, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		defer busy.Close()

		ln, err := ListenUDP("127.0.0.1", busy.LocalAddr().(*net.UDPAddr).Port)
		require.Error(t, err)
		require.Nil(t, ln)
	})

	t.Run("Accept inner closeCh and closed acceptCh", func(t *testing.T) {
		for range 20 {
			ln := &UDPListener{
				acceptCh:  make(chan net.Conn, 1),
				writeCh:   make(chan *UDPPacket, 1),
				closeCh:   make(chan struct{}),
				fakeConns: make(map[string]*FakeUDPConn),
			}
			fc := NewFakeUDPConn(ln, &net.UDPAddr{}, &net.UDPAddr{})
			ln.acceptCh <- fc
			ln.signalClose()

			conn, err := ln.Accept()
			require.Nil(t, conn)
			require.Error(t, err)
			_ = fc.Close()
		}

		// Closed acceptCh with open closeCh hits !ok branch cleanly.
		ln2 := &UDPListener{
			acceptCh: make(chan net.Conn),
			closeCh:  make(chan struct{}),
		}
		close(ln2.acceptCh)
		conn, err := ln2.Accept()
		require.Nil(t, conn)
		require.ErrorContains(t, err, "closed")
	})
}
