package streamserver

import (
	"bufio"
	"net"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/test/e2e/pkg/rpc"
)

func TestStreamServerConnectionTrackingAndGracefulClose(t *testing.T) {
	s := New(TCP, WithBindPort(0))
	err := s.Run()
	require.NoError(t, err)

	addr := s.l.Addr().String()

	// Connect a client
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)

	// Send RPC echo request
	testPayload := []byte("hello stream server")
	_, err = rpc.WriteBytes(conn, testPayload)
	require.NoError(t, err)

	resp, err := rpc.ReadBytes(conn)
	require.NoError(t, err)
	require.Equal(t, testPayload, resp)

	// Verify connection is tracked
	s.connsMu.Lock()
	require.Equal(t, 1, len(s.conns))
	s.connsMu.Unlock()

	// Close server. It must close active connections and wait for goroutines to exit.
	closeDone := make(chan struct{})
	go func() {
		defer close(closeDone)
		_ = s.Close()
	}()

	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("s.Close() did not complete in time")
	}

	// Verify conns map is empty
	s.connsMu.Lock()
	require.Equal(t, 0, len(s.conns))
	require.True(t, s.closed)
	s.connsMu.Unlock()

	// Reading from client connection should now fail (server closed it)
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err = conn.Read(make([]byte, 10))
	require.Error(t, err)
	_ = conn.Close()
}

func TestStreamServerUDPAndCustomHandler(t *testing.T) {
	t.Run("TCP WithRespContent", func(t *testing.T) {
		fixedContent := []byte("fixed response")
		s := New(TCP, WithBindPort(0), WithRespContent(fixedContent))
		require.NoError(t, s.Run())
		defer s.Close()

		addr := net.JoinHostPort(s.BindAddr(), strconv.Itoa(s.BindPort()))
		conn, err := net.Dial("tcp", addr)
		require.NoError(t, err)
		defer conn.Close()

		_, err = rpc.WriteBytes(conn, []byte("ignored request"))
		require.NoError(t, err)

		resp, err := rpc.ReadBytes(conn)
		require.NoError(t, err)
		require.Equal(t, fixedContent, resp)
	})

	t.Run("UDP WithRespContent", func(t *testing.T) {
		fixedContent := []byte("fixed udp response")
		s := New(UDP, WithBindAddr("127.0.0.1"), WithBindPort(0), WithRespContent(fixedContent))
		require.NoError(t, s.Run())
		defer s.Close()

		require.Positive(t, s.BindPort())
		conn, err := net.Dial("udp", net.JoinHostPort(s.BindAddr(), strconv.Itoa(s.BindPort())))
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))

		_, err = rpc.WriteBytes(conn, []byte("ignored udp request"))
		require.NoError(t, err)

		resp, err := rpc.ReadBytes(bufio.NewReader(conn))
		require.NoError(t, err)
		require.Equal(t, fixedContent, resp)
	})

	t.Run("WithCustomHandler TCP and UDP", func(t *testing.T) {
		for _, netType := range []Type{TCP, UDP} {
			t.Run(string(netType), func(t *testing.T) {
				var called atomic.Int32
				custom := WithCustomHandler(func(c net.Conn) {
					defer c.Close()
					called.Add(1)
					buf := make([]byte, 32)
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					_, _ = c.Write(append([]byte("custom:"), buf[:n]...))
				})
				s := New(netType, WithBindAddr("127.0.0.1"), WithBindPort(0), custom)
				require.NoError(t, s.Run())
				defer s.Close()

				require.Positive(t, s.BindPort())
				conn, err := net.Dial(string(netType), net.JoinHostPort(s.BindAddr(), strconv.Itoa(s.BindPort())))
				require.NoError(t, err)
				defer conn.Close()
				require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))

				_, err = conn.Write([]byte("ping"))
				require.NoError(t, err)

				got := make([]byte, 64)
				n, err := conn.Read(got)
				require.NoError(t, err)
				require.Equal(t, "custom:ping", string(got[:n]))
				require.Equal(t, int32(1), called.Load())
			})
		}
	})

	t.Run("nil option and option returning nil do not panic", func(t *testing.T) {
		var s *Server
		require.NotPanics(t, func() {
			s = New(TCP, nil, func(*Server) *Server { return nil }, WithBindPort(0))
		})
		require.NotNil(t, s)
		require.NoError(t, s.Run())
		defer s.Close()
		require.Positive(t, s.BindPort())
	})
}

func TestStreamServerBindAddrAndPort(t *testing.T) {
	s := New(TCP, WithBindAddr("127.0.0.1"), WithBindPort(12345))
	require.Equal(t, "127.0.0.1", s.BindAddr())
	require.Equal(t, 12345, s.BindPort())
	require.Equal(t, "12345", strconv.Itoa(s.BindPort()))
}

func TestStreamServerRunFailureAndCloseDoesNotPanic(t *testing.T) {
	t.Run("UDP", func(t *testing.T) {
		blocker, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = blocker.Close() }()

		port := blocker.LocalAddr().(*net.UDPAddr).Port
		s := New(UDP, WithBindAddr("127.0.0.1"), WithBindPort(port))

		require.Error(t, s.Run())
		require.Nil(t, s.l)
		require.True(t, s.l == nil, "s.l must be untyped nil after UDP Run() failure")
		require.NotPanics(t, func() {
			require.NoError(t, s.Close())
		})
		require.NotPanics(t, func() {
			require.NoError(t, s.Close())
		})
		require.Error(t, s.Run())
	})

	t.Run("TCP", func(t *testing.T) {
		blocker, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = blocker.Close() }()

		port := blocker.Addr().(*net.TCPAddr).Port
		s := New(TCP, WithBindAddr("127.0.0.1"), WithBindPort(port))

		require.Error(t, s.Run())
		require.Nil(t, s.l)
		require.True(t, s.l == nil)
		require.NotPanics(t, func() {
			require.NoError(t, s.Close())
		})
		require.NotPanics(t, func() {
			require.NoError(t, s.Close())
		})
	})

	t.Run("Unix", func(t *testing.T) {
		sockPath := filepath.Join(t.TempDir(), "conflict.sock")
		blocker, err := net.Listen("unix", sockPath)
		require.NoError(t, err)
		defer func() { _ = blocker.Close() }()

		s := New(Unix, WithBindAddr(sockPath))

		require.Error(t, s.Run())
		require.Nil(t, s.l)
		require.True(t, s.l == nil)
		require.NotPanics(t, func() {
			require.NoError(t, s.Close())
		})
		require.NotPanics(t, func() {
			require.NoError(t, s.Close())
		})
	})

	t.Run("UnknownType", func(t *testing.T) {
		s := New(Type("invalid"))
		require.Error(t, s.Run())
		require.Nil(t, s.l)
		require.True(t, s.l == nil)
		require.NotPanics(t, func() {
			require.NoError(t, s.Close())
		})
	})
}

func TestStreamServerUDPEchoAndClose(t *testing.T) {
	s := New(UDP, WithBindAddr("127.0.0.1"), WithBindPort(0))
	require.NoError(t, s.Run())

	addr := s.l.Addr().String()
	conn, err := net.Dial("udp", addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	payload := []byte("hello udp stream server")
	_, err = rpc.WriteBytes(conn, payload)
	require.NoError(t, err)

	resp, err := rpc.ReadBytes(bufio.NewReader(conn))
	require.NoError(t, err)
	require.Equal(t, payload, resp)

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- s.Close()
	}()

	select {
	case err = <-closeDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("UDP s.Close() did not complete in time")
	}

	s.connsMu.Lock()
	require.True(t, s.closed)
	require.Empty(t, s.conns)
	s.connsMu.Unlock()
}

func TestStreamServerLifecycleAndConcurrency(t *testing.T) {
	t.Run("nil_and_zero_value", func(t *testing.T) {
		var nilServer *Server
		require.Error(t, nilServer.Run())
		require.NotPanics(t, func() {
			require.NoError(t, nilServer.Close())
		})
		require.Equal(t, "", nilServer.BindAddr())
		require.Equal(t, 0, nilServer.BindPort())

		zeroServer := &Server{}
		require.Error(t, zeroServer.Run())
		require.NotPanics(t, func() {
			require.NoError(t, zeroServer.Close())
		})

		zeroTCP := &Server{netType: TCP, bindAddr: "127.0.0.1"}
		require.NoError(t, zeroTCP.Run())
		require.NoError(t, zeroTCP.Close())
	})

	t.Run("repeated_run_and_run_after_close", func(t *testing.T) {
		s := New(TCP, WithBindAddr("127.0.0.1"), WithBindPort(0))
		require.NoError(t, s.Run())
		require.Error(t, s.Run(), "second Run() must fail without leaking listener")

		// First listener must remain functional after rejected second Run().
		conn, err := net.Dial("tcp", s.l.Addr().String())
		require.NoError(t, err)
		payload := []byte("still alive")
		_, err = rpc.WriteBytes(conn, payload)
		require.NoError(t, err)
		resp, err := rpc.ReadBytes(conn)
		require.NoError(t, err)
		require.Equal(t, payload, resp)
		_ = conn.Close()

		require.NoError(t, s.Close())
		require.Error(t, s.Run(), "Run() after Close() must fail")
	})

	t.Run("concurrent_run_and_close", func(t *testing.T) {
		for _, netType := range []Type{TCP, UDP} {
			for range 10 {
				s := New(netType, WithBindAddr("127.0.0.1"), WithBindPort(0))
				const workers = 8
				start := make(chan struct{})
				var successCount atomic.Int32
				var errCount atomic.Int32
				var wg sync.WaitGroup

				for range workers {
					wg.Go(func() {
						<-start
						if err := s.Run(); err != nil {
							errCount.Add(1)
						} else {
							successCount.Add(1)
						}
					})
					wg.Go(func() {
						<-start
						_ = s.Close()
					})
				}

				close(start)

				done := make(chan struct{})
				go func() {
					wg.Wait()
					close(done)
				}()

				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatalf("concurrent Run/Close deadlocked for %s", netType)
				}

				require.LessOrEqual(t, successCount.Load(), int32(1))
				require.Equal(t, int32(workers), successCount.Load()+errCount.Load())
				require.NoError(t, s.Close())
			}
		}
	})
}

func TestStreamServerUDPTrafficConcurrentClose(t *testing.T) {
	const (
		iterations = 10
		numClients = 4
	)
	payload := []byte("udp-flood")

	for range iterations {
		s := New(UDP, WithBindAddr("127.0.0.1"), WithBindPort(0))
		require.NoError(t, s.Run())

		addr := s.l.Addr().String()

		// Confirm the UDP server is actively accepting and echoing before flooding.
		probeConn, err := net.Dial("udp", addr)
		require.NoError(t, err)
		require.NoError(t, probeConn.SetDeadline(time.Now().Add(2*time.Second)))
		_, err = rpc.WriteBytes(probeConn, payload)
		require.NoError(t, err)
		resp, err := rpc.ReadBytes(bufio.NewReader(probeConn))
		require.NoError(t, err)
		require.Equal(t, payload, resp)
		_ = probeConn.Close()

		stopFlood := make(chan struct{})
		var startedWg sync.WaitGroup
		var clientWg sync.WaitGroup
		var writeCount atomic.Int64

		for range numClients {
			startedWg.Add(1)
			clientWg.Go(func() {
				conn, dialErr := net.Dial("udp", addr)
				if dialErr != nil {
					startedWg.Done()
					t.Errorf("net.Dial(udp) failed: %v", dialErr)
					return
				}
				defer func() { _ = conn.Close() }()

				_, writeErr := rpc.WriteBytes(conn, payload)
				startedWg.Done()
				if writeErr != nil {
					return
				}
				writeCount.Add(1)

				for {
					select {
					case <-stopFlood:
						return
					default:
					}
					if _, err := rpc.WriteBytes(conn, payload); err != nil {
						return
					}
					writeCount.Add(1)
				}
			})
		}

		startedWg.Wait()
		// Keep client packet flood active across concurrent s.Close() calls.
		time.Sleep(2 * time.Millisecond)

		var closeWg sync.WaitGroup
		for range 2 {
			closeWg.Go(func() {
				if closeErr := s.Close(); closeErr != nil {
					t.Errorf("s.Close() failed: %v", closeErr)
				}
			})
		}

		closeDone := make(chan struct{})
		go func() {
			closeWg.Wait()
			close(stopFlood)
			close(closeDone)
		}()

		select {
		case <-closeDone:
		case <-time.After(3 * time.Second):
			close(stopFlood)
			clientWg.Wait()
			t.Fatal("streamserver UDP Close() deadlocked under active traffic")
		}

		clientsDone := make(chan struct{})
		go func() {
			clientWg.Wait()
			close(clientsDone)
		}()

		select {
		case <-clientsDone:
		case <-time.After(3 * time.Second):
			t.Fatal("UDP flood clients did not exit in time")
		}

		require.Positive(t, writeCount.Load())
		require.NoError(t, s.Close())

		s.connsMu.Lock()
		require.True(t, s.closed)
		require.Empty(t, s.conns)
		s.connsMu.Unlock()
	}
}
