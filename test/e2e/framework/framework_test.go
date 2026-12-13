package framework

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/onsi/gomega"
	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/test/e2e/mock/server/streamserver"
	"github.com/fatedier/frp/test/e2e/pkg/port"
	"github.com/fatedier/frp/test/e2e/pkg/request"
)

type countingCloseServer struct {
	bindAddr string
	bindPort int
	closes   atomic.Int32
}

func (s *countingCloseServer) Run() error       { return nil }
func (s *countingCloseServer) Close() error     { s.closes.Add(1); return nil }
func (s *countingCloseServer) BindAddr() string { return s.bindAddr }
func (s *countingCloseServer) BindPort() int    { return s.bindPort }

func TestFrameworkRenderTemplatesErrorReleasesPorts(t *testing.T) {
	for _, tc := range []struct {
		name string
		tmpl string
	}{
		{
			name: "template parse error",
			tmpl: "port={{ .PortRenderErr }}\n{{",
		},
		{
			name: "template execute error",
			tmpl: "port={{ .PortRenderErr }}\n{{ call .NonExistentFunc }}",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pa := port.NewAllocator(21100, 21109, 1, 0)
			f := &Framework{
				portAllocator: pa,
				usedPorts:     make(map[string]int),
			}

			// Keep 1 port allocated for RenderTemplates; drain the other 9 first so
			// we can detect a leak of the 1 port allocated inside RenderTemplates.
			held := make([]int, 0, 9)
			for range 9 {
				p := pa.Get()
				require.Greater(t, p, 0)
				held = append(held, p)
			}

			outs, ports, err := f.RenderTemplates([]string{tc.tmpl})
			require.Error(t, err)
			require.Nil(t, outs)
			require.Nil(t, ports)

			// The single port allocated during genPortsFromTemplates must have been released.
			reacquired := pa.Get()
			require.Greater(t, reacquired, 0, "RenderTemplates leaked allocated port on %s", tc.name)
			pa.Release(reacquired)
			for _, p := range held {
				pa.Release(p)
			}
		})
	}
}

func TestFrameworkAfterEachClearsRegisteredServers(t *testing.T) {
	gomega.RegisterTestingT(t)

	tmpDir, err := os.MkdirTemp("", "frp-e2e-srv-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	t.Setenv("TMPDIR", tmpDir)

	pa := port.NewAllocator(21120, 21149, 1, 0)
	f := &Framework{
		portAllocator: pa,
		usedPorts:     make(map[string]int),
	}

	s1 := &countingCloseServer{bindAddr: "127.0.0.1", bindPort: 10001}
	f.BeforeEach()
	f.RunServer("Srv1", s1)
	require.Equal(t, 10001, f.PortByName("Srv1"))

	f.AfterEach()
	require.Equal(t, int32(1), s1.closes.Load())
	require.Nil(t, f.servers, "AfterEach must reset f.servers to nil")

	// Second spec cycle must not re-close s1.
	s2 := &countingCloseServer{bindAddr: "127.0.0.1", bindPort: 10002}
	f.BeforeEach()
	f.RunServer("Srv2", s2)
	f.AfterEach()

	require.Equal(t, int32(1), s1.closes.Load(), "s1.Close() was called again in subsequent AfterEach")
	require.Equal(t, int32(1), s2.closes.Load())
	require.Nil(t, f.servers)
}

func TestFrameworkRunServerEphemeralPort(t *testing.T) {
	gomega.RegisterTestingT(t)

	f := &Framework{
		usedPorts: make(map[string]int),
	}
	s := streamserver.New(streamserver.TCP, streamserver.WithBindPort(0))
	f.RunServer("EphemeralTCP", s)
	t.Cleanup(func() { _ = s.Close() })

	require.Positive(t, f.PortByName("EphemeralTCP"))
	require.Equal(t, s.BindPort(), f.PortByName("EphemeralTCP"))
}

func TestNewMockServersExhaustedAllocatorReleasesPorts(t *testing.T) {
	// MockServers needs 6 ports; give allocator only 4 so allocation exhausts mid-way.
	pa := port.NewAllocator(21160, 21163, 1, 0)
	zeroSock := filepath.Join(os.TempDir(), "frp_echo_server_0.sock")
	_ = os.Remove(zeroSock)

	ms := NewMockServers(pa)
	require.NotNil(t, ms)
	require.Zero(t, ms.UDSPort())
	require.Empty(t, ms.GetTemplateParams())
	require.ErrorContains(t, ms.Run(), "mock servers not initialized")
	require.NotPanics(t, func() { ms.Close() })

	_, statErr := os.Stat(zeroSock)
	require.True(t, os.IsNotExist(statErr), "exhausted allocator must not create frp_echo_server_0.sock")

	// All 4 ports must have been released back to the allocator.
	reacquired := make([]int, 0, 4)
	for range 4 {
		p := pa.Get()
		require.Greater(t, p, 0, "NewMockServers leaked partial port on exhaustion")
		reacquired = append(reacquired, p)
	}
	require.Len(t, reacquired, 4)
	require.Zero(t, pa.Get())
}

func TestWaitForTCPHelpersAndRequestExpect(t *testing.T) {
	gomega.RegisterTestingT(t)

	require.ErrorContains(t, WaitForTCPUnreachable("127.0.0.1:1", 0, time.Second), "invalid interval")
	require.ErrorContains(t, WaitForTCPUnreachable("127.0.0.1:1", -time.Millisecond, time.Second), "invalid interval")
	require.ErrorContains(t, WaitForTCPUnreachable("127.0.0.1:1", time.Millisecond, 0), "invalid timeout")
	require.ErrorContains(t, WaitForTCPUnreachable("127.0.0.1:1", time.Millisecond, -time.Millisecond), "invalid timeout")

	require.ErrorContains(t, WaitForTCPReady("127.0.0.1:1", 0), "invalid timeout")
	require.ErrorContains(t, WaitForTCPReady("127.0.0.1:1", -time.Millisecond), "invalid timeout")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	tcpPort := ln.Addr().(*net.TCPAddr).Port

	require.NoError(t, WaitForTCPReady(addr, time.Second))
	require.ErrorContains(t, WaitForTCPUnreachable(addr, 10*time.Millisecond, 40*time.Millisecond), "timeout waiting for TCP unreachable")

	require.NoError(t, ln.Close())
	require.NoError(t, WaitForTCPUnreachable(addr, 10*time.Millisecond, time.Second))
	require.ErrorContains(t, WaitForTCPReady(addr, 80*time.Millisecond), "timeout waiting for TCP readiness")

	// Exercise HTTP handler/response code helpers and RequestExpect builder.
	rec := httptest.NewRecorder()
	SpecifiedHTTPBodyHandler([]byte("custom-body"))(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, "custom-body", rec.Body.String())

	require.True(t, ExpectResponseCode(http.StatusOK)(&request.Response{Code: http.StatusOK}))
	require.False(t, ExpectResponseCode(http.StatusOK)(&request.Response{Code: http.StatusNotFound}))

	httpSrv := httptest.NewServer(SpecifiedHTTPBodyHandler([]byte("ok-http")))
	defer httpSrv.Close()
	httpPort := httpSrv.Listener.Addr().(*net.TCPAddr).Port

	f := &Framework{usedPorts: map[string]int{"web": httpPort}}
	re := NewRequestExpect(f).
		Request(NewHTTPRequest()).
		PortName("web").
		ExpectResp([]byte("ok-http")).
		Explain("http check")
	re.Ensure(ExpectResponseCode(http.StatusOK))

	NewRequestExpect(f).
		Port(tcpPort).
		RequestModify(func(r *request.Request) {
			r.Timeout(100 * time.Millisecond)
		}).
		ExpectError(true).
		EnsureEventually(200*time.Millisecond, 20*time.Millisecond)
	_ = fmt.Sprint(httpPort)
}
