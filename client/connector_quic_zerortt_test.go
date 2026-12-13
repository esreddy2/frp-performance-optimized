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

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	frplog "github.com/fatedier/frp/pkg/util/log"
)

// frp must never use QUIC 0-RTT. The first message frp sends on a QUIC
// connection carries the client's credential, and 0-RTT early data is
// replayable, so an on-path attacker could capture the client's first flight
// and replay it to authenticate as that client. frp therefore neither offers
// nor accepts early data.
//
// This test points the connector at a server that supports everything 0-RTT
// needs (session tickets, an early listener and Allow0RTT) and checks that
// frp still performs a full, non-resumed handshake.
func TestQUICConnectorDoesNotUse0RTT(t *testing.T) {
	serverCert, serverKey := generateSelfSignedCert(t, "example.com")
	certificate, err := tls.X509KeyPair(serverCert, serverKey)
	require.NoError(t, err)

	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"frp"},
		// The server offers session resumption, so a client that wanted to
		// resume or to use 0-RTT could do so here.
		SessionTicketsDisabled: false,
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	quicTransport := &quic.Transport{Conn: udpConn}
	defer quicTransport.Close()

	listener, err := quicTransport.ListenEarly(serverTLS, &quic.Config{Allow0RTT: true})
	require.NoError(t, err)
	defer listener.Close()

	accepted := make(chan *quic.Conn, 4)
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()

	cfg := &v1.ClientCommonConfig{
		ServerAddr: "127.0.0.1",
		ServerPort: udpConn.LocalAddr().(*net.UDPAddr).Port,
	}
	cfg.Transport.Protocol = "quic"
	require.NoError(t, cfg.Complete())
	cfg.Transport.QUIC.Enable0RTT = new(true)

	connector := NewConnector(context.Background(), cfg)
	defer connector.Close()

	// Two connections: the first one collects the server's session ticket, so
	// a client that keeps a session cache could resume or use 0-RTT on the
	// second one.
	for i := range 2 {
		require.NoError(t, connector.Open(), "connection %d", i)

		impl := connector.(*defaultConnectorImpl)
		// quic.DialAddr returns after the handshake completed, while
		// quic.DialAddrEarly returns before it. A completed handshake
		// therefore shows that the client did not use the early dial API.
		select {
		case <-impl.quicConn.HandshakeComplete():
		default:
			t.Fatalf("the handshake must be complete when the connector opens connection %d", i)
		}
		// A client session cache is the other prerequisite for 0-RTT:
		// without a session ticket the client cannot derive 0-RTT keys.
		tlsConfig, err := impl.clientTLSConfig()
		require.NoError(t, err)
		require.Nil(t, tlsConfig.ClientSessionCache, "the client must not keep a TLS session cache")

		state := impl.quicConn.ConnectionState()
		require.False(t, state.Used0RTT, "the client must not use 0-RTT on connection %d", i)
		require.False(t, state.TLS.DidResume, "the client must not resume a TLS session on connection %d", i)

		var serverConn *quic.Conn
		select {
		case serverConn = <-accepted:
			require.False(t, serverConn.ConnectionState().Used0RTT, "the server must not see 0-RTT on connection %d", i)
		case <-time.After(10 * time.Second):
			t.Fatalf("timeout waiting for the server to accept connection %d", i)
		}
		// Perform a deterministic stream round-trip so the server's
		// post-handshake frames (such as NewSessionTicket) are flushed and
		// processed by the client before closing the connection.
		rtCtx, rtCancel := context.WithTimeout(context.Background(), 5*time.Second)
		serverStream, err := serverConn.OpenStreamSync(rtCtx)
		require.NoError(t, err)
		_, err = serverStream.Write([]byte("ok"))
		require.NoError(t, err)
		require.NoError(t, serverStream.Close())

		clientStream, err := impl.quicConn.AcceptStream(rtCtx)
		require.NoError(t, err)
		_, err = io.ReadAll(clientStream)
		require.NoError(t, err)
		rtCancel()
		require.NoError(t, impl.quicConn.CloseWithError(0, ""))
	}
}

// captureQUICWarnLogs redirects frplog via InitLogger so updates are
// synchronized with loggerMu against concurrent readers (e.g. background
// goroutines from other tests). Callers and subtests MUST NOT call t.Parallel()
// because frplog is process-global.
func captureQUICWarnLogs(t *testing.T) func() string {
	t.Helper()
	logFile := filepath.Join(t.TempDir(), "quic-warn.log")
	frplog.InitLogger(logFile, "warn", 1, true)
	t.Cleanup(func() {
		frplog.InitLogger("console", "info", 1, false)
	})
	return func() string {
		data, err := os.ReadFile(logFile)
		if errors.Is(err, os.ErrNotExist) {
			return ""
		}
		require.NoError(t, err)
		return string(data)
	}
}

func countEnable0RttWarningLines(output string) int {
	count := 0
	for line := range strings.SplitSeq(output, "\n") {
		lower := strings.ToLower(line)
		if ((strings.Contains(lower, "0-rtt") || strings.Contains(lower, "0rtt")) &&
			(strings.Contains(lower, "disabled") || strings.Contains(lower, "token"))) ||
			strings.Contains(lower, "enable0rtt") {
			count++
		}
	}
	return count
}

func startTestQUICServer(t *testing.T) (port int, caFile string) {
	t.Helper()
	serverCert, serverKey := generateSelfSignedCert(t, "example.com")
	certificate, err := tls.X509KeyPair(serverCert, serverKey)
	require.NoError(t, err)

	caFile = filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, serverCert, 0o600))

	serverTLS := &tls.Config{
		Certificates:           []tls.Certificate{certificate},
		NextProtos:             []string{"frp"},
		SessionTicketsDisabled: true,
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	quicTransport := &quic.Transport{Conn: udpConn}
	t.Cleanup(func() { _ = quicTransport.Close() })

	listener, err := quicTransport.Listen(serverTLS, &quic.Config{Allow0RTT: false})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			if _, err := listener.Accept(t.Context()); err != nil {
				return
			}
		}
	}()

	return udpConn.LocalAddr().(*net.UDPAddr).Port, caFile
}

func TestQUICConnectorEnable0RTTLogsWarningOnce(t *testing.T) {
	readLogs := captureQUICWarnLogs(t)
	port, caFile := startTestQUICServer(t)

	cfg := &v1.ClientCommonConfig{
		ServerAddr: "127.0.0.1",
		ServerPort: port,
	}
	cfg.Transport.Protocol = "quic"
	require.NoError(t, cfg.Complete())
	cfg.Transport.TLS.TrustedCaFile = caFile
	cfg.Transport.TLS.ServerName = "example.com"
	cfg.Transport.QUIC.Enable0RTT = new(true)

	connector := NewConnector(context.Background(), cfg)
	defer connector.Close()

	for range 3 {
		require.NoError(t, connector.Open())
		stream, err := connector.Connect()
		require.NoError(t, err)
		require.NoError(t, stream.Close())

		impl := connector.(*defaultConnectorImpl)
		tlsConfig, err := impl.clientTLSConfig()
		require.NoError(t, err)
		require.Nil(t, tlsConfig.ClientSessionCache)
		require.False(t, impl.quicConn.ConnectionState().Used0RTT)
	}

	logged := readLogs()
	require.Equal(t, 1, countEnable0RttWarningLines(logged))
	require.Contains(t, logged, "enable0Rtt")
	require.Contains(t, logged, "0-RTT")
	require.Contains(t, logged, "disabled")
	require.Contains(t, logged, "token")

	// A new connector instance (e.g. on reconnect) logs the warning once for itself.
	connector2 := NewConnector(context.Background(), cfg)
	defer connector2.Close()
	require.NoError(t, connector2.Open())

	logged = readLogs()
	require.Equal(t, 2, countEnable0RttWarningLines(logged))
}

func TestQUICConnectorEnable0RTTFalseDoesNotLogWarning(t *testing.T) {
	port, caFile := startTestQUICServer(t)

	t.Run("explicit false", func(t *testing.T) {
		readLogs := captureQUICWarnLogs(t)
		cfg := &v1.ClientCommonConfig{
			ServerAddr: "127.0.0.1",
			ServerPort: port,
		}
		cfg.Transport.Protocol = "quic"
		require.NoError(t, cfg.Complete())
		cfg.Transport.TLS.TrustedCaFile = caFile
		cfg.Transport.TLS.ServerName = "example.com"
		cfg.Transport.QUIC.Enable0RTT = new(false)

		connector := NewConnector(context.Background(), cfg)
		defer connector.Close()
		require.NoError(t, connector.Open())
		logged := readLogs()
		require.Equal(t, 0, countEnable0RttWarningLines(logged))
		require.NotContains(t, logged, "enable0Rtt")
	})

	t.Run("nil", func(t *testing.T) {
		readLogs := captureQUICWarnLogs(t)
		cfg := &v1.ClientCommonConfig{
			ServerAddr: "127.0.0.1",
			ServerPort: port,
		}
		cfg.Transport.Protocol = "quic"
		require.NoError(t, cfg.Complete())
		cfg.Transport.TLS.TrustedCaFile = caFile
		cfg.Transport.TLS.ServerName = "example.com"
		cfg.Transport.QUIC.Enable0RTT = nil

		connector := NewConnector(context.Background(), cfg)
		defer connector.Close()
		require.NoError(t, connector.Open())
		logged := readLogs()
		require.Equal(t, 0, countEnable0RttWarningLines(logged))
		require.NotContains(t, logged, "enable0Rtt")
	})

	t.Run("non-quic protocol with Enable0RTT true", func(t *testing.T) {
		readLogs := captureQUICWarnLogs(t)
		cfg := &v1.ClientCommonConfig{
			ServerAddr: "127.0.0.1",
			ServerPort: 7000,
		}
		cfg.Transport.Protocol = "tcp"
		require.NoError(t, cfg.Complete())
		cfg.Transport.TCPMux = new(false)
		cfg.Transport.QUIC.Enable0RTT = new(true)

		connector := NewConnector(context.Background(), cfg)
		defer connector.Close()
		require.NoError(t, connector.Open())
		logged := readLogs()
		require.Equal(t, 0, countEnable0RttWarningLines(logged))
		require.NotContains(t, logged, "enable0Rtt")
	})
}

func TestQUICConnectorEnable0RTTWarningOnRepeatedReconnectFailures(t *testing.T) {
	readLogs := captureQUICWarnLogs(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	cfg := &v1.ClientCommonConfig{
		ServerAddr: "127.0.0.1",
		ServerPort: 7000,
	}
	cfg.Transport.Protocol = "quic"
	require.NoError(t, cfg.Complete())
	cfg.Transport.TLS.UseSystemCa = true
	cfg.Transport.QUIC.Enable0RTT = new(true)

	connector := NewConnector(ctx, cfg)
	defer connector.Close()

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers+2)
	for range workers {
		wg.Go(func() {
			errs <- connector.Open()
		})
	}
	wg.Wait()
	for range 2 {
		errs <- connector.Open()
	}
	close(errs)

	for err := range errs {
		require.ErrorContains(t, err, "quicBindPort")
	}
	require.Equal(t, 1, countEnable0RttWarningLines(readLogs()))

	connector2 := NewConnector(ctx, cfg)
	defer connector2.Close()
	require.ErrorContains(t, connector2.Open(), "quicBindPort")
	require.Equal(t, 2, countEnable0RttWarningLines(readLogs()))
}

func countOpenFDs(t *testing.T) int {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("FD counting requires /proc/self/fd on Linux")
	}
	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	return len(entries)
}

func TestQUICConnectorLocalIPDialFailureClosesUDPSocket(t *testing.T) {
	t.Run("invalid ConnectServerLocalIP returns error", func(t *testing.T) {
		cfg := &v1.ClientCommonConfig{
			ServerAddr: "127.0.0.1",
			ServerPort: 7000,
		}
		cfg.Transport.Protocol = "quic"
		require.NoError(t, cfg.Complete())
		cfg.Transport.ConnectServerLocalIP = "not-an-ip"

		connector := NewConnector(context.Background(), cfg)
		defer connector.Close()
		err := connector.Open()
		require.ErrorContains(t, err, "invalid ConnectServerLocalIP")
	})

	t.Run("failed tr.Dial closes udpConn without leaking FDs", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		cfg := &v1.ClientCommonConfig{
			ServerAddr: "127.0.0.1",
			ServerPort: 7000,
		}
		cfg.Transport.Protocol = "quic"
		require.NoError(t, cfg.Complete())
		cfg.Transport.ConnectServerLocalIP = "127.0.0.1"

		connector := NewConnector(ctx, cfg)
		defer connector.Close()

		// Warm up once before taking FD baseline.
		require.ErrorContains(t, connector.Open(), "quicBindPort")
		fdsBefore := countOpenFDs(t)

		for range 10 {
			err := connector.Open()
			require.ErrorContains(t, err, "quicBindPort")
		}

		fdsAfter := countOpenFDs(t)
		require.LessOrEqual(t, fdsAfter, fdsBefore, "failed ConnectServerLocalIP QUIC Dials leaked UDP FDs: before=%d after=%d", fdsBefore, fdsAfter)
	})

	t.Run("successful LocalIP dial binds local IP and Close releases udpConn", func(t *testing.T) {
		port, caFile := startTestQUICServer(t)

		cfg := &v1.ClientCommonConfig{
			ServerAddr: "127.0.0.1",
			ServerPort: port,
		}
		cfg.Transport.Protocol = "quic"
		require.NoError(t, cfg.Complete())
		cfg.Transport.ConnectServerLocalIP = "127.0.0.1"
		cfg.Transport.TLS.TrustedCaFile = caFile
		cfg.Transport.TLS.ServerName = "example.com"

		connector := NewConnector(context.Background(), cfg)
		require.NoError(t, connector.Open())

		impl := connector.(*defaultConnectorImpl)
		localAddr, ok := impl.quicConn.LocalAddr().(*net.UDPAddr)
		require.True(t, ok)
		require.Equal(t, "127.0.0.1", localAddr.IP.String())
		require.NotZero(t, localAddr.Port)

		stream, err := connector.Connect()
		require.NoError(t, err)
		require.NoError(t, stream.Close())

		require.NoError(t, connector.Close())

		// udpConn must be closed synchronously so the local UDP port can be rebound immediately.
		rebound, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: localAddr.Port})
		require.NoError(t, err, "connector.Close() did not close local QUIC UDP socket")
		require.NoError(t, rebound.Close())
	})
}
