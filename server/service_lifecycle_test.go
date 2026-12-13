package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/config/v1/validation"
	"github.com/fatedier/frp/pkg/msg"
	netpkg "github.com/fatedier/frp/pkg/util/net"
	"github.com/fatedier/frp/pkg/util/util"
	"github.com/fatedier/frp/pkg/util/version"
)

type lifecycleListener struct {
	net.Listener
	accepted, closeEntered, closeResume chan struct{}
	acceptOnce, closeOnce               sync.Once
	accepts, closes                     atomic.Int64
}

func (l *lifecycleListener) Accept() (net.Conn, error) {
	l.accepts.Add(1)
	l.acceptOnce.Do(func() { close(l.accepted) })
	return l.Listener.Accept()
}

func (l *lifecycleListener) Close() error {
	l.closes.Add(1)
	err := l.Listener.Close()
	if l.closeEntered != nil {
		l.closeOnce.Do(func() { close(l.closeEntered) })
		<-l.closeResume
	}
	return err
}

func freeLifecycleTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func newLifecycleTestService(t *testing.T, web bool) (*Service, *lifecycleListener, []string) {
	t.Helper()
	cfg := &v1.ServerConfig{
		BindAddr: "127.0.0.1", ProxyBindAddr: "127.0.0.1",
	}
	if web {
		cfg.WebServer = v1.WebServerConfig{Addr: "127.0.0.1", Port: freeLifecycleTCPPort(t)}
		cfg.VhostHTTPPort = freeLifecycleTCPPort(t)
	}
	require.NoError(t, cfg.Complete())
	cfg.BindPort = 0
	_, err := validation.NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.NoError(t, err)
	svr, err := NewService(cfg)
	require.NoError(t, err)
	l := &lifecycleListener{Listener: svr.listener, accepted: make(chan struct{})}
	svr.listener = l
	addresses := []string{l.Addr().String()}
	if web {
		addresses = append(addresses, svr.webServer.Address())
		addresses = append(addresses, net.JoinHostPort(cfg.ProxyBindAddr, fmt.Sprint(cfg.VhostHTTPPort)))
	}
	assertLifecyclePorts(t, addresses, false)
	return svr, l, addresses
}

func assertLifecyclePorts(t *testing.T, addresses []string, released bool) {
	t.Helper()
	for _, address := range addresses {
		ln, err := net.Listen("tcp", address)
		if ln != nil {
			_ = ln.Close()
		}
		if released {
			require.NoError(t, err, "listener %s was not released", address)
		} else {
			require.Error(t, err, "listener %s was not bound", address)
		}
	}
}

func TestNewServiceDoesNotLeakWebServerOnBindFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	cfg := &v1.ServerConfig{
		BindAddr:      "127.0.0.1",
		BindPort:      ln.Addr().(*net.TCPAddr).Port,
		ProxyBindAddr: "127.0.0.1",
		WebServer:     v1.WebServerConfig{Addr: "127.0.0.1", Port: freeLifecycleTCPPort(t)},
	}
	require.NoError(t, cfg.Complete())

	svr, err := NewService(cfg)
	if svr != nil {
		defer svr.Close()
	}
	require.ErrorContains(t, err, "create server listener error")
	require.ErrorContains(t, err, ln.Addr().String())
	require.Nil(t, svr)
	assertLifecyclePorts(t, []string{net.JoinHostPort(cfg.WebServer.Addr, fmt.Sprint(cfg.WebServer.Port))}, true)
}

func countPortManagerWorkers(t *testing.T) int {
	t.Helper()
	var profile bytes.Buffer
	require.NoError(t, pprof.Lookup("goroutine").WriteTo(&profile, 2))
	count := 0
	for stack := range strings.SplitSeq(profile.String(), "\n\n") {
		if strings.Contains(stack, "github.com/fatedier/frp/server/ports.(*Manager).cleanReservedPortsWorker") {
			count++
		}
	}
	return count
}

func TestNewServiceDoesNotLeakPortManagerWorkersOnWebServerFailure(t *testing.T) {
	for _, mode := range []string{"port conflict", "invalid TLS certificate"} {
		t.Run(mode, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer ln.Close()
			cfg := &v1.ServerConfig{
				BindAddr:      "127.0.0.1",
				ProxyBindAddr: "127.0.0.1",
				WebServer:     v1.WebServerConfig{Addr: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port},
			}
			require.NoError(t, cfg.Complete())
			cfg.BindPort = 0
			if mode == "invalid TLS certificate" {
				dir := t.TempDir()
				certFile := filepath.Join(dir, "cert.pem")
				keyFile := filepath.Join(dir, "key.pem")
				require.NoError(t, os.WriteFile(certFile, []byte("invalid certificate"), 0o600))
				require.NoError(t, os.WriteFile(keyFile, []byte("invalid key"), 0o600))
				cfg.WebServer.TLS = &v1.TLSConfig{CertFile: certFile, KeyFile: keyFile}
				require.NoError(t, ln.Close())
			}

			workersBefore := countPortManagerWorkers(t)
			for range 5 {
				svr, err := NewService(cfg)
				if svr != nil {
					defer svr.Close()
				}
				require.Nil(t, svr)
				if mode == "port conflict" {
					var listenErr *net.OpError
					require.ErrorAs(t, err, &listenErr)
					require.Equal(t, "listen", listenErr.Op)
					require.Equal(t, ln.Addr().String(), listenErr.Addr.String())
				} else {
					require.ErrorContains(t, err, "failed to find any PEM data in certificate input")
				}
			}
			workersAfter := countPortManagerWorkers(t)
			t.Logf("port-manager workers after 5 failed constructions: before=%d after=%d", workersBefore, workersAfter)
			require.Equal(t, workersBefore, workersAfter, "failed construction leaked port-manager workers")
		})
	}
}

func TestNewServiceReleasesListenersOnWebServerFailure(t *testing.T) {
	for _, mode := range []string{"port conflict", "invalid TLS certificate"} {
		t.Run(mode, func(t *testing.T) {
			cfg := &v1.ServerConfig{
				BindAddr:      "127.0.0.1",
				ProxyBindAddr: "127.0.0.1",
				WebServer:     v1.WebServerConfig{Addr: "127.0.0.1"},
			}
			require.NoError(t, cfg.Complete())
			dir := t.TempDir()
			cfg.SSHTunnelGateway.AutoGenPrivateKeyPath = filepath.Join(dir, "ssh_key")

			// Hold reservations together so each listener gets a distinct port.
			tcpPorts := []*int{
				&cfg.BindPort, &cfg.TCPMuxHTTPConnectPort, &cfg.SSHTunnelGateway.BindPort,
				&cfg.VhostHTTPPort, &cfg.VhostHTTPSPort, &cfg.WebServer.Port,
			}
			tcpReservations := make([]net.Listener, 0, len(tcpPorts))
			tcpAddresses := make([]string, 0, len(tcpPorts))
			for _, port := range tcpPorts {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				t.Cleanup(func() { _ = ln.Close() })
				*port = ln.Addr().(*net.TCPAddr).Port
				tcpReservations = append(tcpReservations, ln)
				tcpAddresses = append(tcpAddresses, ln.Addr().String())
			}
			udpPorts := []*int{&cfg.KCPBindPort, &cfg.QUICBindPort}
			udpReservations := make([]net.PacketConn, 0, len(udpPorts))
			udpAddresses := make([]string, 0, len(udpPorts))
			for _, port := range udpPorts {
				conn, err := net.ListenPacket("udp", "127.0.0.1:0")
				require.NoError(t, err)
				t.Cleanup(func() { _ = conn.Close() })
				*port = conn.LocalAddr().(*net.UDPAddr).Port
				udpReservations = append(udpReservations, conn)
				udpAddresses = append(udpAddresses, conn.LocalAddr().String())
			}

			webReservation := tcpReservations[len(tcpReservations)-1]
			if mode == "invalid TLS certificate" {
				certFile := filepath.Join(dir, "cert.pem")
				keyFile := filepath.Join(dir, "key.pem")
				require.NoError(t, os.WriteFile(certFile, []byte("invalid certificate"), 0o600))
				require.NoError(t, os.WriteFile(keyFile, []byte("invalid key"), 0o600))
				cfg.WebServer.TLS = &v1.TLSConfig{CertFile: certFile, KeyFile: keyFile}
				require.NoError(t, webReservation.Close())
			}
			for _, ln := range tcpReservations[:len(tcpReservations)-1] {
				require.NoError(t, ln.Close())
			}
			for _, conn := range udpReservations {
				require.NoError(t, conn.Close())
			}

			svr, err := NewService(cfg)
			if svr != nil {
				defer svr.Close()
			}
			require.Nil(t, svr)
			if mode == "port conflict" {
				var listenErr *net.OpError
				require.ErrorAs(t, err, &listenErr)
				require.Equal(t, "listen", listenErr.Op)
				require.Equal(t, webReservation.Addr().String(), listenErr.Addr.String())
				assertLifecyclePorts(t, []string{webReservation.Addr().String()}, false)
				require.NoError(t, webReservation.Close())
			} else {
				require.ErrorContains(t, err, "failed to find any PEM data in certificate input")
			}
			assertLifecyclePorts(t, tcpAddresses, true)
			for _, address := range udpAddresses {
				conn, err := net.ListenPacket("udp", address)
				require.NoError(t, err, "UDP listener %s was not released", address)
				require.NoError(t, conn.Close())
			}
		})
	}
}

func TestServiceRunAfterEarlyShutdown(t *testing.T) {
	for _, mode := range []string{"close before Run", "close before Run with web", "parent already cancelled"} {
		t.Run(mode, func(t *testing.T) {
			svr, listener, addresses := newLifecycleTestService(t, mode == "close before Run with web")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			defer svr.Close()
			if mode != "parent already cancelled" {
				require.NoError(t, svr.Close())
				assertLifecyclePorts(t, addresses, true)
			} else {
				cancel()
			}
			done := make(chan struct{})
			go func() { svr.Run(ctx); close(done) }()
			waitForSignal(t, done, "Run after early shutdown")
			require.Zero(t, listener.accepts.Load(), "closed service started accepting")
			require.Equal(t, int64(1), listener.closes.Load())
			assertLifecyclePorts(t, addresses, true)
		})
	}
}

func TestMetricsCollectors(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		webPort, metricsPort    int
		enablePrometheus        bool
		wantMem, wantPrometheus bool
	}{
		{name: "nothing enabled"},
		{name: "web server only", webPort: 7500, wantMem: true},
		{
			name: "web server with enablePrometheus", webPort: 7500, enablePrometheus: true,
			wantMem: true, wantPrometheus: true,
		},
		{
			// enablePrometheus alone has no endpoint to serve metrics from, so the
			// Prometheus collector must stay off, as it did before metricsServer.
			name: "enablePrometheus without listeners", enablePrometheus: true,
		},
		{
			// The in-memory collector only backs the dashboard API.
			name: "metrics server only", metricsPort: 7501, wantPrometheus: true,
		},
		{
			name: "both servers", webPort: 7500, metricsPort: 7501,
			wantMem: true, wantPrometheus: true,
		},
		{
			name: "both servers with enablePrometheus", webPort: 7500, metricsPort: 7501, enablePrometheus: true,
			wantMem: true, wantPrometheus: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &v1.ServerConfig{
				WebServer:        v1.WebServerConfig{Port: tc.webPort},
				MetricsServer:    v1.MetricsServerConfig{Port: tc.metricsPort},
				EnablePrometheus: tc.enablePrometheus,
			}
			mem, prometheus := metricsCollectors(cfg)
			require.Equal(t, tc.wantMem, mem, "EnableMem")
			require.Equal(t, tc.wantPrometheus, prometheus, "EnablePrometheus")
		})
	}
}

func TestServiceCloseMarksClosedBeforeCleanup(t *testing.T) {
	svr, listener, addresses := newLifecycleTestService(t, false)
	listener.closeEntered, listener.closeResume = make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(listener.closeResume) }) }
	defer release()
	closeDone := make(chan struct{})
	go func() { _ = svr.Close(); close(closeDone) }()
	waitForSignal(t, listener.closeEntered, "Close cleanup barrier")
	runDone := make(chan struct{})
	go func() { svr.Run(context.Background()); close(runDone) }()
	waitForSignal(t, runDone, "Run to observe closed before cleanup finishes")
	require.Zero(t, listener.accepts.Load(), "Run started during cleanup")
	assertLifecyclePorts(t, addresses, false)
	release()
	waitForSignal(t, closeDone, "Close cleanup to finish")
	assertLifecyclePorts(t, addresses, true)
}

func TestServiceParentCancellationAndCloseShareCleanup(t *testing.T) {
	svr, listener, addresses := newLifecycleTestService(t, false)
	listener.closeEntered, listener.closeResume = make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(listener.closeResume) }) }
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan struct{})
	go func() { svr.Run(ctx); close(runDone) }()
	waitForSignal(t, listener.accepted, "main listener Accept")
	cancel()
	waitForSignal(t, listener.closeEntered, "parent cancellation to close main listener")
	closeDone := make(chan struct{})
	go func() { _ = svr.Close(); close(closeDone) }()
	release()
	waitForSignal(t, closeDone, "external Close to finish")
	waitForSignal(t, runDone, "Run cleanup to finish")
	require.Equal(t, int64(1), listener.closes.Load(), "cleanup ran more than once")
	assertLifecyclePorts(t, addresses, true)
}

// TestNewServiceReleasesMainListenerOnKCPFailure verifies that when KCP
// listener creation fails, NewService releases the main TCP listener and the
// muxer Serve goroutine instead of leaking them. The main listener must be
// re-bindable after a failed construction.
func TestNewServiceReleasesMainListenerOnKCPFailure(t *testing.T) {
	// Reserve the main bind port, then release it so NewService can bind it.
	mainLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	mainPort := mainLn.Addr().(*net.TCPAddr).Port
	require.NoError(t, mainLn.Close())
	// Reserve the KCP bind port so NewService fails at the KCP step. KCP
	// binds a UDP socket, so hold a UDP listener on the same port.
	kcpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer kcpConn.Close()
	cfg := &v1.ServerConfig{
		BindAddr:      "127.0.0.1",
		BindPort:      mainPort,
		ProxyBindAddr: "127.0.0.1",
		KCPBindPort:   kcpConn.LocalAddr().(*net.UDPAddr).Port,
	}
	require.NoError(t, cfg.Complete())

	svr, err := NewService(cfg)
	if svr != nil {
		defer svr.Close()
	}
	require.Error(t, err, "KCP bind on a held port should fail")
	require.Nil(t, svr, "failed construction must not return a service")

	// The main listener must have been released: binding the same address
	// must succeed.
	mainAddress := net.JoinHostPort(cfg.BindAddr, strconv.Itoa(cfg.BindPort))
	mainLn2, err := net.Listen("tcp", mainAddress)
	require.NoError(t, err, "main listener was not released after KCP failure")
	require.NoError(t, mainLn2.Close())
}

// TestNewServiceReleasesMainListenerOnQUICFailure verifies that when QUIC
// listener creation fails, NewService releases the main TCP listener and the
// muxer Serve goroutine instead of leaking them.
func TestNewServiceReleasesMainListenerOnQUICFailure(t *testing.T) {
	mainLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	mainPort := mainLn.Addr().(*net.TCPAddr).Port
	require.NoError(t, mainLn.Close())
	// QUIC owns the UDP socket directly, so hold a UDP listener on the port.
	quicConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer quicConn.Close()
	cfg := &v1.ServerConfig{
		BindAddr:      "127.0.0.1",
		BindPort:      mainPort,
		ProxyBindAddr: "127.0.0.1",
		QUICBindPort:  quicConn.LocalAddr().(*net.UDPAddr).Port,
	}
	require.NoError(t, cfg.Complete())

	svr, err := NewService(cfg)
	if svr != nil {
		defer svr.Close()
	}
	require.Error(t, err, "QUIC bind on a held port should fail")
	require.Nil(t, svr, "failed construction must not return a service")

	mainAddress := net.JoinHostPort(cfg.BindAddr, strconv.Itoa(cfg.BindPort))
	mainLn2, err := net.Listen("tcp", mainAddress)
	require.NoError(t, err, "main listener was not released after QUIC failure")
	require.NoError(t, mainLn2.Close())
}

func TestNewServiceReleasesListenersOnTransportFailure(t *testing.T) {
	for _, protocol := range []string{"kcp", "quic"} {
		t.Run(protocol, func(t *testing.T) {
			blocked, err := net.ListenPacket("udp", "127.0.0.1:0")
			require.NoError(t, err)
			defer blocked.Close()
			cfg := &v1.ServerConfig{BindAddr: "127.0.0.1", ProxyBindAddr: "127.0.0.1"}
			require.NoError(t, cfg.Complete())

			// Reserve both TCP ports together to keep the test addresses distinct.
			var (
				addresses = make([]string, 0, 2)
				listeners = make([]net.Listener, 0, 2)
			)
			for _, port := range []*int{&cfg.TCPMuxHTTPConnectPort, &cfg.BindPort} {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				t.Cleanup(func() { _ = ln.Close() })
				*port = ln.Addr().(*net.TCPAddr).Port
				addresses = append(addresses, ln.Addr().String())
				listeners = append(listeners, ln)
			}
			// No service starts until every reservation has been released.
			for _, ln := range listeners {
				require.NoError(t, ln.Close())
			}
			if protocol == "kcp" {
				cfg.KCPBindPort = blocked.LocalAddr().(*net.UDPAddr).Port
			} else {
				cfg.QUICBindPort = blocked.LocalAddr().(*net.UDPAddr).Port
				kcpReservation, err := net.ListenPacket("udp", "127.0.0.1:0")
				require.NoError(t, err)
				cfg.KCPBindPort = kcpReservation.LocalAddr().(*net.UDPAddr).Port
				require.NoError(t, kcpReservation.Close())
			}
			svr, err := NewService(cfg)
			if svr != nil {
				defer svr.Close()
			}
			require.Nil(t, svr)
			require.ErrorContains(t, err, "listen on "+protocol+" udp address")
			assertLifecyclePorts(t, addresses, true)
			if protocol == "quic" {
				conn, err := net.ListenPacket("udp", net.JoinHostPort(cfg.BindAddr, fmt.Sprint(cfg.KCPBindPort)))
				require.NoError(t, err, "KCP listener was not released")
				require.NoError(t, conn.Close())
			}
		})
	}
}

func TestNewServiceReleasesTCPMuxOnBindFailure(t *testing.T) {
	blocked, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer blocked.Close()
	cfg := &v1.ServerConfig{
		BindAddr: "127.0.0.1", ProxyBindAddr: "127.0.0.1",
		BindPort:              blocked.Addr().(*net.TCPAddr).Port,
		TCPMuxHTTPConnectPort: freeLifecycleTCPPort(t),
	}
	require.NoError(t, cfg.Complete())
	svr, err := NewService(cfg)
	if svr != nil {
		defer svr.Close()
	}
	require.Nil(t, svr)
	require.ErrorContains(t, err, "create server listener error")
	require.ErrorContains(t, err, blocked.Addr().String())
	assertLifecyclePorts(t, []string{net.JoinHostPort(cfg.ProxyBindAddr, fmt.Sprint(cfg.TCPMuxHTTPConnectPort))}, true)
}

func TestNewServiceReleasesListenersOnVhostHTTPSBindFailure(t *testing.T) {
	blocked, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer blocked.Close()

	cfg := &v1.ServerConfig{
		BindAddr:       "127.0.0.1",
		ProxyBindAddr:  "127.0.0.1",
		VhostHTTPSPort: blocked.Addr().(*net.TCPAddr).Port,
	}
	require.NoError(t, cfg.Complete())

	tcpPorts := []*int{&cfg.BindPort, &cfg.TCPMuxHTTPConnectPort, &cfg.VhostHTTPPort}
	tcpReservations := make([]net.Listener, 0, len(tcpPorts))
	tcpAddresses := make([]string, 0, len(tcpPorts))
	for _, port := range tcpPorts {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		*port = ln.Addr().(*net.TCPAddr).Port
		tcpReservations = append(tcpReservations, ln)
		tcpAddresses = append(tcpAddresses, ln.Addr().String())
	}

	udpPorts := []*int{&cfg.KCPBindPort, &cfg.QUICBindPort}
	udpReservations := make([]net.PacketConn, 0, len(udpPorts))
	udpAddresses := make([]string, 0, len(udpPorts))
	for _, port := range udpPorts {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		*port = conn.LocalAddr().(*net.UDPAddr).Port
		udpReservations = append(udpReservations, conn)
		udpAddresses = append(udpAddresses, conn.LocalAddr().String())
	}

	for _, ln := range tcpReservations {
		require.NoError(t, ln.Close())
	}
	for _, conn := range udpReservations {
		require.NoError(t, conn.Close())
	}

	svr, err := NewService(cfg)
	if svr != nil {
		defer svr.Close()
	}
	require.Nil(t, svr)
	require.ErrorContains(t, err, "create server listener error")
	require.ErrorContains(t, err, blocked.Addr().String())

	assertLifecyclePorts(t, tcpAddresses, true)
	for _, address := range udpAddresses {
		conn, err := net.ListenPacket("udp", address)
		require.NoError(t, err, "UDP listener %s was not released", address)
		require.NoError(t, conn.Close())
	}
	assertLifecyclePorts(t, []string{blocked.Addr().String()}, false)
}

func TestServiceHandleQUICListenerAcceptsAndDrainsOnClose(t *testing.T) {
	cfg := &v1.ServerConfig{
		BindAddr:      "127.0.0.1",
		ProxyBindAddr: "127.0.0.1",
		QUICBindPort:  freeLifecycleUDPPort(t),
	}
	require.NoError(t, cfg.Complete())
	cfg.BindPort = 0
	_, err := validation.NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.NoError(t, err)

	svr, err := NewService(cfg)
	require.NoError(t, err)
	defer svr.Close()

	quicAddr := svr.quicConn.LocalAddr().String()

	ctx := t.Context()
	runDone := make(chan struct{})
	go func() {
		svr.Run(ctx)
		close(runDone)
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	qConn, err := quic.DialAddr(dialCtx, quicAddr, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"frp"},
	}, nil)
	require.NoError(t, err)
	defer qConn.CloseWithError(0, "")

	stream, err := qConn.OpenStreamSync(dialCtx)
	require.NoError(t, err)
	streamConn := netpkg.QuicStreamToNetConn(stream, qConn)
	msgConn := msg.NewConn(streamConn, msg.NewV1ReadWriter(streamConn))
	now := time.Now().Unix()
	require.NoError(t, msgConn.WriteMsg(&msg.Login{
		Version:      version.Full(),
		Timestamp:    now,
		PrivilegeKey: util.GetAuthKey("", now),
		RunID:        "quic-lifecycle-run",
	}))
	var loginResp msg.LoginResp
	require.NoError(t, msgConn.ReadMsgInto(&loginResp))
	require.Empty(t, loginResp.Error)
	require.Equal(t, "quic-lifecycle-run", loginResp.RunID)

	// Closing the service must drain HandleQUICListener / quicConnsWG and release the UDP port.
	require.NoError(t, svr.Close())
	waitForSignal(t, runDone, "Run exit after Close with active QUIC connection")

	select {
	case <-qConn.Context().Done():
	case <-time.After(3 * time.Second):
		t.Fatal("QUIC client connection was not closed on Service.Close()")
	}

	rebound, err := net.ListenPacket("udp", quicAddr)
	require.NoError(t, err, "QUIC UDP port was not released after Close()")
	require.NoError(t, rebound.Close())
}

func TestNewServiceReleasesListenersOnAdditionalFailurePaths(t *testing.T) {
	t.Run("MetricsServer port conflict and invalid TLS", func(t *testing.T) {
		for _, mode := range []string{"port conflict", "invalid TLS certificate"} {
			t.Run(mode, func(t *testing.T) {
				cfg := &v1.ServerConfig{
					BindAddr:      "127.0.0.1",
					ProxyBindAddr: "127.0.0.1",
					WebServer:     v1.WebServerConfig{Addr: "127.0.0.1"},
					MetricsServer: v1.MetricsServerConfig{Addr: "127.0.0.1"},
				}
				require.NoError(t, cfg.Complete())
				dir := t.TempDir()
				cfg.SSHTunnelGateway.AutoGenPrivateKeyPath = filepath.Join(dir, "ssh_key")

				tcpPorts := []*int{
					&cfg.BindPort, &cfg.TCPMuxHTTPConnectPort, &cfg.SSHTunnelGateway.BindPort,
					&cfg.VhostHTTPPort, &cfg.VhostHTTPSPort, &cfg.WebServer.Port, &cfg.MetricsServer.Port,
				}
				tcpReservations := make([]net.Listener, 0, len(tcpPorts))
				tcpAddresses := make([]string, 0, len(tcpPorts))
				for _, port := range tcpPorts {
					ln, err := net.Listen("tcp", "127.0.0.1:0")
					require.NoError(t, err)
					t.Cleanup(func() { _ = ln.Close() })
					*port = ln.Addr().(*net.TCPAddr).Port
					tcpReservations = append(tcpReservations, ln)
					tcpAddresses = append(tcpAddresses, ln.Addr().String())
				}

				udpPorts := []*int{&cfg.KCPBindPort, &cfg.QUICBindPort}
				udpReservations := make([]net.PacketConn, 0, len(udpPorts))
				udpAddresses := make([]string, 0, len(udpPorts))
				for _, port := range udpPorts {
					conn, err := net.ListenPacket("udp", "127.0.0.1:0")
					require.NoError(t, err)
					t.Cleanup(func() { _ = conn.Close() })
					*port = conn.LocalAddr().(*net.UDPAddr).Port
					udpReservations = append(udpReservations, conn)
					udpAddresses = append(udpAddresses, conn.LocalAddr().String())
				}

				metricsReservation := tcpReservations[len(tcpReservations)-1]
				if mode == "invalid TLS certificate" {
					certFile := filepath.Join(dir, "cert.pem")
					keyFile := filepath.Join(dir, "key.pem")
					require.NoError(t, os.WriteFile(certFile, []byte("invalid cert"), 0o600))
					require.NoError(t, os.WriteFile(keyFile, []byte("invalid key"), 0o600))
					cfg.MetricsServer.TLS = &v1.TLSConfig{CertFile: certFile, KeyFile: keyFile}
					require.NoError(t, metricsReservation.Close())
				}
				for _, ln := range tcpReservations[:len(tcpReservations)-1] {
					require.NoError(t, ln.Close())
				}
				for _, conn := range udpReservations {
					require.NoError(t, conn.Close())
				}

				svr, err := NewService(cfg)
				if svr != nil {
					defer svr.Close()
				}
				require.Nil(t, svr)
				require.Error(t, err)
				if mode == "port conflict" {
					require.NoError(t, metricsReservation.Close())
				}
				assertLifecyclePorts(t, tcpAddresses, true)
				for _, address := range udpAddresses {
					conn, err := net.ListenPacket("udp", address)
					require.NoError(t, err, "UDP listener %s was not released", address)
					require.NoError(t, conn.Close())
				}
			})
		}
	})

	t.Run("VhostHTTPPort bind failure", func(t *testing.T) {
		blocked, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer blocked.Close()

		cfg := &v1.ServerConfig{
			BindAddr:      "127.0.0.1",
			ProxyBindAddr: "127.0.0.1",
			VhostHTTPPort: blocked.Addr().(*net.TCPAddr).Port,
		}
		require.NoError(t, cfg.Complete())
		cfg.SSHTunnelGateway.AutoGenPrivateKeyPath = filepath.Join(t.TempDir(), "ssh_key")

		tcpPorts := []*int{&cfg.BindPort, &cfg.TCPMuxHTTPConnectPort, &cfg.SSHTunnelGateway.BindPort}
		tcpReservations := make([]net.Listener, 0, len(tcpPorts))
		tcpAddresses := make([]string, 0, len(tcpPorts))
		for _, port := range tcpPorts {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = ln.Close() })
			*port = ln.Addr().(*net.TCPAddr).Port
			tcpReservations = append(tcpReservations, ln)
			tcpAddresses = append(tcpAddresses, ln.Addr().String())
		}
		udpPorts := []*int{&cfg.KCPBindPort, &cfg.QUICBindPort}
		udpReservations := make([]net.PacketConn, 0, len(udpPorts))
		udpAddresses := make([]string, 0, len(udpPorts))
		for _, port := range udpPorts {
			conn, err := net.ListenPacket("udp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			*port = conn.LocalAddr().(*net.UDPAddr).Port
			udpReservations = append(udpReservations, conn)
			udpAddresses = append(udpAddresses, conn.LocalAddr().String())
		}
		for _, ln := range tcpReservations {
			require.NoError(t, ln.Close())
		}
		for _, conn := range udpReservations {
			require.NoError(t, conn.Close())
		}

		svr, err := NewService(cfg)
		if svr != nil {
			defer svr.Close()
		}
		require.Nil(t, svr)
		require.ErrorContains(t, err, "create vhost http listener error")
		assertLifecyclePorts(t, tcpAddresses, true)
		for _, address := range udpAddresses {
			conn, err := net.ListenPacket("udp", address)
			require.NoError(t, err, "UDP listener %s was not released", address)
			require.NoError(t, conn.Close())
		}
	})

	t.Run("SSHTunnelGateway bind failure", func(t *testing.T) {
		blocked, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer blocked.Close()

		cfg := &v1.ServerConfig{
			BindAddr:      "127.0.0.1",
			ProxyBindAddr: "127.0.0.1",
		}
		require.NoError(t, cfg.Complete())
		cfg.SSHTunnelGateway.BindPort = blocked.Addr().(*net.TCPAddr).Port
		cfg.SSHTunnelGateway.AutoGenPrivateKeyPath = filepath.Join(t.TempDir(), "ssh_key")

		tcpPorts := []*int{&cfg.BindPort, &cfg.TCPMuxHTTPConnectPort}
		tcpReservations := make([]net.Listener, 0, len(tcpPorts))
		tcpAddresses := make([]string, 0, len(tcpPorts))
		for _, port := range tcpPorts {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = ln.Close() })
			*port = ln.Addr().(*net.TCPAddr).Port
			tcpReservations = append(tcpReservations, ln)
			tcpAddresses = append(tcpAddresses, ln.Addr().String())
		}
		udpPorts := []*int{&cfg.KCPBindPort, &cfg.QUICBindPort}
		udpReservations := make([]net.PacketConn, 0, len(udpPorts))
		udpAddresses := make([]string, 0, len(udpPorts))
		for _, port := range udpPorts {
			conn, err := net.ListenPacket("udp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			*port = conn.LocalAddr().(*net.UDPAddr).Port
			udpReservations = append(udpReservations, conn)
			udpAddresses = append(udpAddresses, conn.LocalAddr().String())
		}
		for _, ln := range tcpReservations {
			require.NoError(t, ln.Close())
		}
		for _, conn := range udpReservations {
			require.NoError(t, conn.Close())
		}

		svr, err := NewService(cfg)
		if svr != nil {
			defer svr.Close()
		}
		require.Nil(t, svr)
		require.ErrorContains(t, err, "create ssh gateway error")
		assertLifecyclePorts(t, tcpAddresses, true)
		for _, address := range udpAddresses {
			conn, err := net.ListenPacket("udp", address)
			require.NoError(t, err, "UDP listener %s was not released", address)
			require.NoError(t, conn.Close())
		}
	})

	t.Run("QUICBindPort Listen failure releases earlier listeners", func(t *testing.T) {
		blockedUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		defer blockedUDP.Close()

		cfg := &v1.ServerConfig{
			BindAddr:      "127.0.0.1",
			ProxyBindAddr: "127.0.0.1",
			QUICBindPort:  blockedUDP.LocalAddr().(*net.UDPAddr).Port,
		}
		require.NoError(t, cfg.Complete())

		tcpPorts := []*int{&cfg.BindPort, &cfg.TCPMuxHTTPConnectPort}
		tcpReservations := make([]net.Listener, 0, len(tcpPorts))
		tcpAddresses := make([]string, 0, len(tcpPorts))
		for _, port := range tcpPorts {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = ln.Close() })
			*port = ln.Addr().(*net.TCPAddr).Port
			tcpReservations = append(tcpReservations, ln)
			tcpAddresses = append(tcpAddresses, ln.Addr().String())
		}
		kcpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		cfg.KCPBindPort = kcpConn.LocalAddr().(*net.UDPAddr).Port
		kcpAddr := kcpConn.LocalAddr().String()
		require.NoError(t, kcpConn.Close())
		for _, ln := range tcpReservations {
			require.NoError(t, ln.Close())
		}

		svr, err := NewService(cfg)
		if svr != nil {
			defer svr.Close()
		}
		require.Nil(t, svr)
		require.ErrorContains(t, err, "listen on quic udp address")
		assertLifecyclePorts(t, tcpAddresses, true)

		kcpRebound, err := net.ListenPacket("udp", kcpAddr)
		require.NoError(t, err, "KCP listener %s was not released", kcpAddr)
		require.NoError(t, kcpRebound.Close())
	})
}
