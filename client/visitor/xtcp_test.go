package visitor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fmux "github.com/fatedier/yamux"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/transport"
	netpkg "github.com/fatedier/frp/pkg/util/net"
)

func newTestQUICClientConfig() *v1.ClientCommonConfig {
	cfg := &v1.ClientCommonConfig{}
	_ = cfg.Complete()
	return cfg
}

func startTestQUICListener(t *testing.T, tlsConf *tls.Config) (*quic.Listener, *net.UDPAddr) {
	t.Helper()
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)

	ln, err := quic.Listen(udpConn, tlsConf, &quic.Config{
		MaxIdleTimeout:     5 * time.Second,
		MaxIncomingStreams: 32,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = ln.Close()
		_ = udpConn.Close()
	})
	return ln, udpConn.LocalAddr().(*net.UDPAddr)
}

func newSelfSignedCertWithSANs(t *testing.T, dnsNames []string, ips []net.IP) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	if serialNumber.Sign() == 0 {
		serialNumber = big.NewInt(1)
	}

	tmpl := x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: "xtcp-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return cert
}

func TestQUICTunnelSessionInitWithEphemeralSelfSignedCert(t *testing.T) {
	serverTLS, err := transport.NewServerTLSConfig("", "", "")
	require.NoError(t, err)
	serverTLS.NextProtos = []string{"frp"}

	ln, raddr := startTestQUICListener(t, serverTLS)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverErrCh := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept(ctx)
		if acceptErr != nil {
			serverErrCh <- acceptErr
			return
		}
		stream, streamErr := conn.AcceptStream(ctx)
		if streamErr != nil {
			serverErrCh <- streamErr
			return
		}
		_, copyErr := io.Copy(stream, stream)
		_ = stream.Close()
		serverErrCh <- copyErr
	}()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)

	session := NewQUICTunnelSession(newTestQUICClientConfig())
	require.NoError(t, session.Init(ctx, clientUDP, raddr))
	defer session.Close()

	streamConn, err := session.OpenConn(ctx)
	require.NoError(t, err)

	payload := []byte("xtcp-quic-echo")
	_, err = streamConn.Write(payload)
	require.NoError(t, err)

	buf := make([]byte, len(payload))
	_, err = io.ReadFull(streamConn, buf)
	require.NoError(t, err)
	require.Equal(t, payload, buf)
	_ = streamConn.Close()

	require.NoError(t, <-serverErrCh)

	session.Close()
	_, err = session.OpenConn(ctx)
	require.ErrorIs(t, err, ErrNoTunnelSession)
}

func TestQUICTunnelSessionInitAllowsSANMismatchWithoutVerificationError(t *testing.T) {
	cert := newSelfSignedCertWithSANs(t, []string{"unrelated-peer.invalid"}, nil)
	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"frp"},
	}

	ln, raddr := startTestQUICListener(t, serverTLS)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		_, _ = ln.Accept(ctx)
	}()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)

	session := NewQUICTunnelSession(newTestQUICClientConfig())
	require.NoError(t, session.Init(ctx, clientUDP, raddr))
	session.Close()
}

func TestQUICTunnelSessionInitRejectsMismatchedNextProtosAndClosedSocket(t *testing.T) {
	t.Run("mismatched_next_protos", func(t *testing.T) {
		serverTLS, err := transport.NewServerTLSConfig("", "", "")
		require.NoError(t, err)
		serverTLS.NextProtos = []string{"other-proto"}

		ln, raddr := startTestQUICListener(t, serverTLS)

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		go func() {
			_, _ = ln.Accept(ctx)
		}()

		clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		defer func() { _ = clientUDP.Close() }()

		session := NewQUICTunnelSession(newTestQUICClientConfig())
		err = session.Init(ctx, clientUDP, raddr)
		require.Error(t, err)
		require.Contains(t, err.Error(), "dial quic error")

		_, openErr := session.OpenConn(ctx)
		require.ErrorIs(t, openErr, ErrNoTunnelSession)
	})

	t.Run("closed_socket_and_canceled_ctx", func(t *testing.T) {
		serverTLS, err := transport.NewServerTLSConfig("", "", "")
		require.NoError(t, err)
		serverTLS.NextProtos = []string{"frp"}

		_, raddr := startTestQUICListener(t, serverTLS)

		clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		require.NoError(t, clientUDP.Close())

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()

		session := NewQUICTunnelSession(newTestQUICClientConfig())
		require.NotPanics(t, func() {
			err = session.Init(ctx, clientUDP, raddr)
		})
		require.Error(t, err)

		_, openErr := session.OpenConn(ctx)
		require.ErrorIs(t, openErr, ErrNoTunnelSession)

		canceledCtx, cancelNow := context.WithCancel(context.Background())
		cancelNow()

		clientUDP2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		defer func() { _ = clientUDP2.Close() }()

		session2 := NewQUICTunnelSession(newTestQUICClientConfig())
		require.Error(t, session2.Init(canceledCtx, clientUDP2, raddr))
		_, openErr2 := session2.OpenConn(context.Background())
		require.ErrorIs(t, openErr2, ErrNoTunnelSession)
	})
}

func TestQUICTunnelSessionConcurrentOpenAndCloseRace(t *testing.T) {
	serverTLS, err := transport.NewServerTLSConfig("", "", "")
	require.NoError(t, err)
	serverTLS.NextProtos = []string{"frp"}

	ln, raddr := startTestQUICListener(t, serverTLS)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		conn, acceptErr := ln.Accept(ctx)
		if acceptErr != nil {
			return
		}
		for {
			stream, streamErr := conn.AcceptStream(ctx)
			if streamErr != nil {
				return
			}
			_ = stream.Close()
		}
	}()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)

	session := NewQUICTunnelSession(newTestQUICClientConfig())
	require.NoError(t, session.Init(ctx, clientUDP, raddr))

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			<-start
			if i%2 == 0 {
				conn, openErr := session.OpenConn(ctx)
				if openErr == nil && conn != nil {
					_ = conn.Close()
				}
			} else {
				session.Close()
			}
		})
	}
	close(start)
	wg.Wait()

	session.Close()
	_, openErr := session.OpenConn(ctx)
	require.ErrorIs(t, openErr, ErrNoTunnelSession)
}

func TestQUICTunnelSessionInitNilAndInvalidInputs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	validCfg := newTestQUICClientConfig()
	validRaddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}

	t.Run("nil_receiver", func(t *testing.T) {
		var nilSession *QUICTunnelSession
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		defer func() { _ = udpConn.Close() }()

		require.NotPanics(t, func() {
			err = nilSession.Init(ctx, udpConn, validRaddr)
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "quic tunnel session is nil")

		require.NotPanics(t, func() {
			_, openErr := nilSession.OpenConn(ctx)
			require.ErrorIs(t, openErr, ErrNoTunnelSession)
			nilSession.Close()
		})
	})

	t.Run("nil_client_cfg", func(t *testing.T) {
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		defer func() { _ = udpConn.Close() }()

		session := NewQUICTunnelSession(nil)
		require.NotPanics(t, func() {
			err = session.Init(ctx, udpConn, validRaddr)
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "client config is nil")

		_, openErr := session.OpenConn(ctx)
		require.ErrorIs(t, openErr, ErrNoTunnelSession)
	})

	t.Run("nil_context", func(t *testing.T) {
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		defer func() { _ = udpConn.Close() }()

		session := NewQUICTunnelSession(validCfg)
		require.NotPanics(t, func() {
			//nolint:staticcheck // intentionally testing nil context guard
			err = session.Init(nil, udpConn, validRaddr)
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "context is nil")

		_, openErr := session.OpenConn(ctx)
		require.ErrorIs(t, openErr, ErrNoTunnelSession)
	})

	t.Run("nil_listen_conn", func(t *testing.T) {
		session := NewQUICTunnelSession(validCfg)
		var err error
		require.NotPanics(t, func() {
			err = session.Init(ctx, nil, validRaddr)
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "listen conn is nil")

		_, openErr := session.OpenConn(ctx)
		require.ErrorIs(t, openErr, ErrNoTunnelSession)
	})

	t.Run("nil_raddr", func(t *testing.T) {
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		defer func() { _ = udpConn.Close() }()

		session := NewQUICTunnelSession(validCfg)
		require.NotPanics(t, func() {
			err = session.Init(ctx, udpConn, nil)
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "remote addr is nil")

		_, openErr := session.OpenConn(ctx)
		require.ErrorIs(t, openErr, ErrNoTunnelSession)
	})

	t.Run("uninitialized_listen_conn", func(t *testing.T) {
		session := NewQUICTunnelSession(validCfg)
		var err error
		require.NotPanics(t, func() {
			err = session.Init(ctx, &net.UDPConn{}, validRaddr)
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "local addr is nil")

		_, openErr := session.OpenConn(ctx)
		require.ErrorIs(t, openErr, ErrNoTunnelSession)
	})
}

func TestKCPTunnelSessionInitNilAndInvalidInputs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	validRaddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}

	t.Run("nil_receiver", func(t *testing.T) {
		var nilSession *KCPTunnelSession
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		defer func() { _ = udpConn.Close() }()

		require.NotPanics(t, func() {
			err = nilSession.Init(ctx, udpConn, validRaddr)
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "kcp tunnel session is nil")

		require.NotPanics(t, func() {
			_, openErr := nilSession.OpenConn(ctx)
			require.ErrorIs(t, openErr, ErrNoTunnelSession)
			nilSession.Close()
		})
	})

	t.Run("nil_listen_conn", func(t *testing.T) {
		session := NewKCPTunnelSession()
		var err error
		require.NotPanics(t, func() {
			err = session.Init(ctx, nil, validRaddr)
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "listen conn is nil")

		_, openErr := session.OpenConn(ctx)
		require.ErrorIs(t, openErr, ErrNoTunnelSession)
	})

	t.Run("nil_raddr", func(t *testing.T) {
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		defer func() { _ = udpConn.Close() }()

		session := NewKCPTunnelSession()
		require.NotPanics(t, func() {
			err = session.Init(ctx, udpConn, nil)
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "remote addr is nil")

		// Verify listenConn was not closed prematurely on nil raddr.
		_, writeErr := udpConn.WriteToUDP([]byte("probe"), validRaddr)
		require.NoError(t, writeErr)

		_, openErr := session.OpenConn(ctx)
		require.ErrorIs(t, openErr, ErrNoTunnelSession)
	})

	t.Run("uninitialized_listen_conn", func(t *testing.T) {
		session := NewKCPTunnelSession()
		var err error
		require.NotPanics(t, func() {
			err = session.Init(ctx, &net.UDPConn{}, validRaddr)
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "local addr is nil")

		_, openErr := session.OpenConn(ctx)
		require.ErrorIs(t, openErr, ErrNoTunnelSession)
	})

	t.Run("canceled_context", func(t *testing.T) {
		canceledCtx, cancelNow := context.WithCancel(context.Background())
		cancelNow()

		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		defer func() { _ = udpConn.Close() }()

		session := NewKCPTunnelSession()
		err = session.Init(canceledCtx, udpConn, validRaddr)
		require.ErrorIs(t, err, context.Canceled)

		_, openErr := session.OpenConn(context.Background())
		require.ErrorIs(t, openErr, ErrNoTunnelSession)
	})
}

func TestQUICTunnelSessionInitAfterCloseAndReInit(t *testing.T) {
	serverTLS, err := transport.NewServerTLSConfig("", "", "")
	require.NoError(t, err)
	serverTLS.NextProtos = []string{"frp"}

	ln, raddr := startTestQUICListener(t, serverTLS)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		for {
			conn, acceptErr := ln.Accept(ctx)
			if acceptErr != nil {
				return
			}
			go func(c *quic.Conn) {
				for {
					stream, streamErr := c.AcceptStream(ctx)
					if streamErr != nil {
						return
					}
					_, _ = io.Copy(stream, stream)
					_ = stream.Close()
				}
			}(conn)
		}
	}()

	session := NewQUICTunnelSession(newTestQUICClientConfig())
	defer session.Close()

	// Calling Close() before Init() mirrors XTCPVisitor's initial OpenConn -> Close path.
	session.Close()

	udp1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	require.NoError(t, session.Init(ctx, udp1, raddr))

	conn1, err := session.OpenConn(ctx)
	require.NoError(t, err)
	_, err = conn1.Write([]byte("one"))
	require.NoError(t, err)
	buf := make([]byte, 3)
	_, err = io.ReadFull(conn1, buf)
	require.NoError(t, err)
	require.Equal(t, []byte("one"), buf)
	_ = conn1.Close()

	// Re-Init without calling Close() first must close the previous session and udp1.
	udp2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	require.NoError(t, session.Init(ctx, udp2, raddr))

	_, err = udp1.WriteToUDP([]byte("after-reinit"), raddr)
	require.ErrorIs(t, err, net.ErrClosed)

	conn2, err := session.OpenConn(ctx)
	require.NoError(t, err)
	_, err = conn2.Write([]byte("two"))
	require.NoError(t, err)
	_, err = io.ReadFull(conn2, buf)
	require.NoError(t, err)
	require.Equal(t, []byte("two"), buf)
	_ = conn2.Close()

	// Init -> Close -> Init reconnect cycle also succeeds.
	session.Close()
	_, err = session.OpenConn(ctx)
	require.ErrorIs(t, err, ErrNoTunnelSession)

	udp3, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	require.NoError(t, session.Init(ctx, udp3, raddr))

	conn3, err := session.OpenConn(ctx)
	require.NoError(t, err)
	_ = conn3.Close()
}

func TestKCPTunnelSessionInitAfterCloseAndReInit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	startKCPPeer := func(t *testing.T, clientAddr *net.UDPAddr) *net.UDPAddr {
		t.Helper()
		serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		serverAddr := serverUDP.LocalAddr().(*net.UDPAddr)
		require.NoError(t, serverUDP.Close())

		sConn, err := net.DialUDP("udp", serverAddr, clientAddr)
		require.NoError(t, err)
		remote, err := netpkg.NewKCPConnFromUDP(sConn, true, clientAddr.String())
		require.NoError(t, err)

		fmuxCfg := fmux.DefaultConfig()
		fmuxCfg.KeepAliveInterval = 10 * time.Second
		fmuxCfg.MaxStreamWindowSize = 6 * 1024 * 1024
		fmuxCfg.LogOutput = io.Discard
		sess, err := fmux.Server(remote, fmuxCfg)
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = sess.Close()
			_ = sConn.Close()
		})

		go func() {
			for {
				stream, acceptErr := sess.Accept()
				if acceptErr != nil {
					return
				}
				go func(s net.Conn) {
					defer s.Close()
					_, _ = io.Copy(s, s)
				}(stream)
			}
		}()
		return serverAddr
	}

	session := NewKCPTunnelSession()
	defer session.Close()

	// Close before Init matches XTCPVisitor's initial OpenConn -> Close path.
	session.Close()

	udp1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	peer1 := startKCPPeer(t, udp1.LocalAddr().(*net.UDPAddr))
	require.NoError(t, session.Init(ctx, udp1, peer1))

	conn1, err := session.OpenConn(ctx)
	require.NoError(t, err)
	_, err = conn1.Write([]byte("kcp-1"))
	require.NoError(t, err)
	buf := make([]byte, 5)
	_, err = io.ReadFull(conn1, buf)
	require.NoError(t, err)
	require.Equal(t, []byte("kcp-1"), buf)
	_ = conn1.Close()

	// Re-Init over existing session closes prior session and allows new stream.
	udp2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	peer2 := startKCPPeer(t, udp2.LocalAddr().(*net.UDPAddr))
	require.NoError(t, session.Init(ctx, udp2, peer2))

	conn2, err := session.OpenConn(ctx)
	require.NoError(t, err)
	_, err = conn2.Write([]byte("kcp-2"))
	require.NoError(t, err)
	_, err = io.ReadFull(conn2, buf)
	require.NoError(t, err)
	require.Equal(t, []byte("kcp-2"), buf)
	_ = conn2.Close()

	session.Close()
	_, err = session.OpenConn(ctx)
	require.ErrorIs(t, err, ErrNoTunnelSession)
}

func TestQUICTunnelSessionCloseDuringInitDial(t *testing.T) {
	serverTLS, err := transport.NewServerTLSConfig("", "", "")
	require.NoError(t, err)
	serverTLS.NextProtos = []string{"frp"}

	ln, serverAddr := startTestQUICListener(t, serverTLS)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Relay UDP datagrams so we can deterministically invoke session.Close()
	// after quic.Dial begins but before the handshake completes.
	relayFront, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	defer func() { _ = relayFront.Close() }()

	relayBack, err := net.DialUDP("udp", nil, serverAddr)
	require.NoError(t, err)
	defer func() { _ = relayBack.Close() }()

	firstPacketSeen := make(chan struct{})
	allowForward := make(chan struct{})
	var clientAddrMu sync.Mutex
	var clientAddr *net.UDPAddr

	go func() {
		buf := make([]byte, 64*1024)
		var once sync.Once
		for {
			n, addr, readErr := relayFront.ReadFromUDP(buf)
			if readErr != nil {
				return
			}
			clientAddrMu.Lock()
			clientAddr = addr
			clientAddrMu.Unlock()
			once.Do(func() {
				close(firstPacketSeen)
				<-allowForward
			})
			_, _ = relayBack.Write(buf[:n])
		}
	}()

	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, readErr := relayBack.Read(buf)
			if readErr != nil {
				return
			}
			clientAddrMu.Lock()
			dst := clientAddr
			clientAddrMu.Unlock()
			if dst != nil {
				_, _ = relayFront.WriteToUDP(buf[:n], dst)
			}
		}
	}()

	serverAccepted := make(chan *quic.Conn, 1)
	go func() {
		acceptCtx, acceptCancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer acceptCancel()
		conn, acceptErr := ln.Accept(acceptCtx)
		if acceptErr == nil && conn != nil {
			serverAccepted <- conn
		}
		close(serverAccepted)
	}()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	defer func() { _ = clientUDP.Close() }()

	session := NewQUICTunnelSession(newTestQUICClientConfig())

	initErrCh := make(chan error, 1)
	go func() {
		initErrCh <- session.Init(ctx, clientUDP, relayFront.LocalAddr().(*net.UDPAddr))
	}()

	<-firstPacketSeen
	session.Close()
	close(allowForward)

	initErr := <-initErrCh
	require.Error(t, initErr)
	require.Contains(t, initErr.Error(), "closed during init")

	_, openErr := session.OpenConn(ctx)
	require.ErrorIs(t, openErr, ErrNoTunnelSession)

	if serverConn := <-serverAccepted; serverConn != nil {
		select {
		case <-serverConn.Context().Done():
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for server QUIC connection to close after aborted Init")
		}
	}
}

func TestQUICTunnelSessionConcurrentInitCloseOpenRace(t *testing.T) {
	serverTLS, err := transport.NewServerTLSConfig("", "", "")
	require.NoError(t, err)
	serverTLS.NextProtos = []string{"frp"}

	ln, raddr := startTestQUICListener(t, serverTLS)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		for {
			conn, acceptErr := ln.Accept(ctx)
			if acceptErr != nil {
				return
			}
			go func(c *quic.Conn) {
				for {
					stream, streamErr := c.AcceptStream(ctx)
					if streamErr != nil {
						return
					}
					_ = stream.Close()
				}
			}(conn)
		}
	}()

	session := NewQUICTunnelSession(newTestQUICClientConfig())
	start := make(chan struct{})
	var wg sync.WaitGroup

	for range 4 {
		wg.Go(func() {
			<-start
			for range 3 {
				udpConn, listenErr := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
				if listenErr != nil {
					continue
				}
				if initErr := session.Init(ctx, udpConn, raddr); initErr != nil {
					_ = udpConn.Close()
				}
			}
		})
	}
	for range 8 {
		wg.Go(func() {
			<-start
			for range 5 {
				conn, openErr := session.OpenConn(ctx)
				if openErr == nil && conn != nil {
					_ = conn.Close()
				}
			}
		})
	}
	for range 4 {
		wg.Go(func() {
			<-start
			for range 5 {
				session.Close()
			}
		})
	}

	close(start)
	wg.Wait()

	session.Close()
	_, openErr := session.OpenConn(ctx)
	require.ErrorIs(t, openErr, ErrNoTunnelSession)
}

func startSingleStreamQUICListener(t *testing.T) *net.UDPAddr {
	t.Helper()
	serverTLS, err := transport.NewServerTLSConfig("", "", "")
	require.NoError(t, err)
	serverTLS.NextProtos = []string{"frp"}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)

	ln, err := quic.Listen(udpConn, serverTLS, &quic.Config{
		MaxIdleTimeout:     5 * time.Second,
		MaxIncomingStreams: 1,
	})
	require.NoError(t, err)

	acceptCtx, acceptCancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, acceptErr := ln.Accept(acceptCtx)
			if acceptErr != nil {
				return
			}
			wg.Go(func() {
				for {
					stream, streamErr := conn.AcceptStream(acceptCtx)
					if streamErr != nil {
						return
					}
					wg.Go(func() {
						_, _ = io.Copy(stream, stream)
						_ = stream.Close()
					})
				}
			})
		}
	})

	t.Cleanup(func() {
		acceptCancel()
		_ = ln.Close()
		_ = udpConn.Close()
		wg.Wait()
	})
	return udpConn.LocalAddr().(*net.UDPAddr)
}

func TestQUICTunnelSessionOpenConnUnblockedByCloseAndReInit(t *testing.T) {
	t.Run("close_unblocks_open_conn", func(t *testing.T) {
		raddr := startSingleStreamQUICListener(t)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		udp1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)

		session := NewQUICTunnelSession(newTestQUICClientConfig())
		defer session.Close()
		require.NoError(t, session.Init(ctx, udp1, raddr))

		// Saturate MaxIncomingStreams=1 by keeping the first stream open.
		stream1, err := session.OpenConn(ctx)
		require.NoError(t, err)
		defer func() { _ = stream1.Close() }()
		_, err = stream1.Write([]byte("hold"))
		require.NoError(t, err)
		echoBuf := make([]byte, 4)
		_, err = io.ReadFull(stream1, echoBuf)
		require.NoError(t, err)
		require.Equal(t, []byte("hold"), echoBuf)

		openCtx, openCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer openCancel()

		entering := make(chan struct{})
		openErrCh := make(chan error, 1)
		go func() {
			close(entering)
			conn, openErr := session.OpenConn(openCtx)
			if conn != nil {
				_ = conn.Close()
			}
			openErrCh <- openErr
		}()

		<-entering
		select {
		case openErr := <-openErrCh:
			t.Fatalf("expected 2nd OpenConn to block with MaxIncomingStreams=1 saturated, got early return: %v", openErr)
		case <-time.After(80 * time.Millisecond):
		}

		closeStart := time.Now()
		session.Close()
		require.Less(t, time.Since(closeStart), time.Second, "Close() must not block on saturated OpenConn")

		select {
		case openErr := <-openErrCh:
			require.Error(t, openErr)
			require.NotErrorIs(t, openErr, ErrNoTunnelSession)
			require.NotErrorIs(t, openErr, context.DeadlineExceeded)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for blocked OpenConn to unblock after Close()")
		}
	})

	t.Run("reinit_unblocks_open_conn", func(t *testing.T) {
		raddr := startSingleStreamQUICListener(t)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		udp1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)

		session := NewQUICTunnelSession(newTestQUICClientConfig())
		defer session.Close()
		require.NoError(t, session.Init(ctx, udp1, raddr))

		// Saturate MaxIncomingStreams=1 by keeping the first stream open.
		stream1, err := session.OpenConn(ctx)
		require.NoError(t, err)
		defer func() { _ = stream1.Close() }()
		_, err = stream1.Write([]byte("hold"))
		require.NoError(t, err)
		echoBuf := make([]byte, 4)
		_, err = io.ReadFull(stream1, echoBuf)
		require.NoError(t, err)
		require.Equal(t, []byte("hold"), echoBuf)

		openCtx, openCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer openCancel()

		entering := make(chan struct{})
		openErrCh := make(chan error, 1)
		go func() {
			close(entering)
			conn, openErr := session.OpenConn(openCtx)
			if conn != nil {
				_ = conn.Close()
			}
			openErrCh <- openErr
		}()

		<-entering
		select {
		case openErr := <-openErrCh:
			t.Fatalf("expected 2nd OpenConn to block with MaxIncomingStreams=1 saturated, got early return: %v", openErr)
		case <-time.After(80 * time.Millisecond):
		}

		udp2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)

		reinitStart := time.Now()
		err = session.Init(ctx, udp2, raddr)
		require.NoError(t, err)
		require.Less(t, time.Since(reinitStart), time.Second, "re-Init() must not block on saturated OpenConn")

		select {
		case openErr := <-openErrCh:
			require.Error(t, openErr)
			require.NotErrorIs(t, openErr, ErrNoTunnelSession)
			require.NotErrorIs(t, openErr, context.DeadlineExceeded)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for blocked OpenConn to unblock after re-Init()")
		}

		// Verify the re-initialized session can open and echo on a fresh stream.
		conn2, err := session.OpenConn(ctx)
		require.NoError(t, err)
		_, err = conn2.Write([]byte("reinit-ok"))
		require.NoError(t, err)
		buf := make([]byte, 9)
		_, err = io.ReadFull(conn2, buf)
		require.NoError(t, err)
		require.Equal(t, []byte("reinit-ok"), buf)
		_ = conn2.Close()
	})

	t.Run("nil_context_uses_background", func(t *testing.T) {
		raddr := startSingleStreamQUICListener(t)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		udp1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)

		session := NewQUICTunnelSession(newTestQUICClientConfig())
		defer session.Close()
		require.NoError(t, session.Init(ctx, udp1, raddr))

		//nolint:staticcheck // intentionally testing nil context fallback
		conn, err := session.OpenConn(nil)
		require.NoError(t, err)
		_, err = conn.Write([]byte("ok"))
		require.NoError(t, err)
		buf := make([]byte, 2)
		_, err = io.ReadFull(conn, buf)
		require.NoError(t, err)
		require.Equal(t, []byte("ok"), buf)
		_ = conn.Close()
	})
}

func TestKCPTunnelSessionOpenConnUnblockedByCloseAndReInit(t *testing.T) {
	newBlackholeAddr := func(t *testing.T) *net.UDPAddr {
		t.Helper()
		blackhole, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		t.Cleanup(func() { _ = blackhole.Close() })
		return blackhole.LocalAddr().(*net.UDPAddr)
	}

	saturateYamuxSynCh := func(t *testing.T, ctx context.Context, session TunnelSession) {
		t.Helper()
		backlog := fmux.DefaultConfig().AcceptBacklog
		for range backlog {
			conn, openErr := session.OpenConn(ctx)
			require.NoError(t, openErr)
			require.NotNil(t, conn)
		}
	}

	t.Run("close_unblocks_open_conn", func(t *testing.T) {
		blackholeAddr := newBlackholeAddr(t)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		udp1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)

		session := NewKCPTunnelSession()
		defer session.Close()
		require.NoError(t, session.Init(ctx, udp1, blackholeAddr))

		saturateYamuxSynCh(t, ctx, session)

		openCtx, openCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer openCancel()

		entering := make(chan struct{})
		openErrCh := make(chan error, 1)
		go func() {
			close(entering)
			conn, openErr := session.OpenConn(openCtx)
			if conn != nil {
				_ = conn.Close()
			}
			openErrCh <- openErr
		}()

		<-entering
		select {
		case openErr := <-openErrCh:
			t.Fatalf("expected 257th OpenConn to block on full yamux synCh, got early return: %v", openErr)
		case <-time.After(80 * time.Millisecond):
		}

		closeStart := time.Now()
		session.Close()
		require.Less(t, time.Since(closeStart), time.Second, "Close() must not block on saturated OpenConn")

		select {
		case openErr := <-openErrCh:
			require.Error(t, openErr)
			require.NotErrorIs(t, openErr, ErrNoTunnelSession)
			require.True(t, errors.Is(openErr, fmux.ErrSessionShutdown), "expected yamux ErrSessionShutdown, got: %v", openErr)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for blocked KCP OpenConn to unblock after Close()")
		}
	})

	t.Run("reinit_unblocks_open_conn", func(t *testing.T) {
		blackholeAddr := newBlackholeAddr(t)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		udp1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)

		session := NewKCPTunnelSession()
		defer session.Close()
		require.NoError(t, session.Init(ctx, udp1, blackholeAddr))

		saturateYamuxSynCh(t, ctx, session)

		openCtx, openCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer openCancel()

		entering := make(chan struct{})
		openErrCh := make(chan error, 1)
		go func() {
			close(entering)
			conn, openErr := session.OpenConn(openCtx)
			if conn != nil {
				_ = conn.Close()
			}
			openErrCh <- openErr
		}()

		<-entering
		select {
		case openErr := <-openErrCh:
			t.Fatalf("expected 257th OpenConn to block on full yamux synCh, got early return: %v", openErr)
		case <-time.After(80 * time.Millisecond):
		}

		// Start a healthy KCP peer for re-Init().
		udp2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		clientAddr2 := udp2.LocalAddr().(*net.UDPAddr)

		serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		peerAddr := serverUDP.LocalAddr().(*net.UDPAddr)
		require.NoError(t, serverUDP.Close())

		sConn, err := net.DialUDP("udp", peerAddr, clientAddr2)
		require.NoError(t, err)
		remote, err := netpkg.NewKCPConnFromUDP(sConn, true, clientAddr2.String())
		require.NoError(t, err)

		fmuxCfg := fmux.DefaultConfig()
		fmuxCfg.KeepAliveInterval = 10 * time.Second
		fmuxCfg.MaxStreamWindowSize = 6 * 1024 * 1024
		fmuxCfg.LogOutput = io.Discard
		peerSess, err := fmux.Server(remote, fmuxCfg)
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = peerSess.Close()
			_ = sConn.Close()
		})
		go func() {
			for {
				stream, acceptErr := peerSess.Accept()
				if acceptErr != nil {
					return
				}
				go func(s net.Conn) {
					defer s.Close()
					_, _ = io.Copy(s, s)
				}(stream)
			}
		}()

		reinitStart := time.Now()
		err = session.Init(ctx, udp2, peerAddr)
		require.NoError(t, err)
		require.Less(t, time.Since(reinitStart), time.Second, "re-Init() must not block on saturated OpenConn")

		select {
		case openErr := <-openErrCh:
			require.Error(t, openErr)
			require.NotErrorIs(t, openErr, ErrNoTunnelSession)
			require.True(t, errors.Is(openErr, fmux.ErrSessionShutdown), "expected yamux ErrSessionShutdown, got: %v", openErr)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for blocked KCP OpenConn to unblock after re-Init()")
		}

		// Verify the re-initialized session can open and echo on a fresh stream.
		conn2, err := session.OpenConn(ctx)
		require.NoError(t, err)
		_, err = conn2.Write([]byte("kcp-reinit"))
		require.NoError(t, err)
		buf := make([]byte, 10)
		_, err = io.ReadFull(conn2, buf)
		require.NoError(t, err)
		require.Equal(t, []byte("kcp-reinit"), buf)
		_ = conn2.Close()
	})

	t.Run("canceled_ctx_checks", func(t *testing.T) {
		canceledCtx, cancelNow := context.WithCancel(context.Background())
		cancelNow()

		session := NewKCPTunnelSession()
		defer session.Close()

		// Uninitialized session still returns ErrNoTunnelSession even if ctx is canceled.
		_, err := session.OpenConn(canceledCtx)
		require.ErrorIs(t, err, ErrNoTunnelSession)

		blackholeAddr := newBlackholeAddr(t)
		udp1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		require.NoError(t, session.Init(context.Background(), udp1, blackholeAddr))

		_, err = session.OpenConn(canceledCtx)
		require.ErrorIs(t, err, context.Canceled)
	})
}

func countMatchingGoroutines(substr string) int {
	var buf bytes.Buffer
	_ = pprof.Lookup("goroutine").WriteTo(&buf, 2)
	count := 0
	for stack := range strings.SplitSeq(buf.String(), "\n\n") {
		if strings.Contains(stack, substr) {
			count++
		}
	}
	return count
}

func TestXTCPVisitorKeepTunnelOpenImmediateCloseNoGoroutineLeak(t *testing.T) {
	baseWorkers := countMatchingGoroutines("keepTunnelOpenWorker")
	baseProcessors := countMatchingGoroutines("processTunnelStartEvents")

	clientCfg := &v1.ClientCommonConfig{}
	require.NoError(t, clientCfg.Complete())
	transporter := transport.NewMessageTransporter(noopMsgSender{})
	vm := NewManager(context.Background(), "run-xtcp-leak", clientCfg, nil, transporter, nil, "")
	defer vm.Close()

	for i := range 100 {
		ctx, cancel := context.WithCancel(context.Background())
		cfg := &v1.XTCPVisitorConfig{
			VisitorBaseConfig: v1.VisitorBaseConfig{
				Name:       "xtcp-leak",
				Type:       "xtcp",
				ServerName: "srv",
				BindPort:   -1,
			},
			KeepTunnelOpen: true,
		}
		cfg.Complete()

		v, err := NewVisitor(ctx, cfg, clientCfg, vm.helper)
		require.NoError(t, err, "iteration %d", i)
		require.NoError(t, v.Run(), "iteration %d", i)
		cancel()
		v.Close()
	}

	require.Eventually(t, func() bool {
		return countMatchingGoroutines("keepTunnelOpenWorker") == baseWorkers &&
			countMatchingGoroutines("processTunnelStartEvents") == baseProcessors
	}, 3*time.Second, 20*time.Millisecond, "keepTunnelOpenWorker or processTunnelStartEvents leaked goroutines")
}

type mockXTCPTunnelSession struct {
	mu          sync.Mutex
	openCalls   atomic.Int32
	closeCalls  atomic.Int32
	openResults []func() (net.Conn, error)
}

func (m *mockXTCPTunnelSession) Init(context.Context, *net.UDPConn, *net.UDPAddr) error {
	return nil
}

func (m *mockXTCPTunnelSession) OpenConn(context.Context) (net.Conn, error) {
	idx := int(m.openCalls.Add(1) - 1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if idx < len(m.openResults) {
		return m.openResults[idx]()
	}
	return nil, ErrNoTunnelSession
}

func (m *mockXTCPTunnelSession) Close() {
	m.closeCalls.Add(1)
}

func TestXTCPVisitorKeepTunnelOpenWorkerTickerChecksAndRetries(t *testing.T) {
	clientCfg := &v1.ClientCommonConfig{}
	require.NoError(t, clientCfg.Complete())
	transporter := transport.NewMessageTransporter(noopMsgSender{})
	vm := NewManager(context.Background(), "run-xtcp-tick", clientCfg, nil, transporter, nil, "")
	defer vm.Close()

	cfg := &v1.XTCPVisitorConfig{
		VisitorBaseConfig: v1.VisitorBaseConfig{
			Name:       "xtcp-tick",
			Type:       "xtcp",
			ServerName: "srv",
			BindPort:   -1,
		},
		KeepTunnelOpen:   true,
		MinRetryInterval: 1,
		MaxRetriesAnHour: 360000,
	}
	cfg.Complete()

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	peerClosed := make(chan error, 1)
	go func() {
		_, err := c2.Read(make([]byte, 1))
		peerClosed <- err
	}()

	sess := &mockXTCPTunnelSession{
		openResults: []func() (net.Conn, error){
			func() (net.Conn, error) {
				return nil, errors.New("broken tunnel")
			},
			func() (net.Conn, error) {
				return c1, nil
			},
		},
	}

	v, err := NewVisitor(context.Background(), cfg, clientCfg, vm.helper)
	require.NoError(t, err)
	xtcpVisitor := v.(*XTCPVisitor)
	xtcpVisitor.session = sess

	require.NoError(t, xtcpVisitor.Run())
	defer xtcpVisitor.Close()

	select {
	case err := <-peerClosed:
		require.ErrorIs(t, err, io.EOF)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for keepTunnelOpenWorker ticker to verify and close tunnel conn")
	}

	require.GreaterOrEqual(t, sess.openCalls.Load(), int32(2))
	require.GreaterOrEqual(t, sess.closeCalls.Load(), int32(1))
}
