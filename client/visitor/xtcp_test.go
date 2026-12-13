package visitor

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/transport"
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

func TestQUICTunnelSessionInitRejectsSANMismatchWithoutVerificationError(t *testing.T) {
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
