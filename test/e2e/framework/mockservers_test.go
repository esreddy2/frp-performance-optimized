package framework

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/onsi/gomega"
	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/test/e2e/pkg/port"
)

func drainAllocator(pa *port.Allocator) int {
	drained := 0
	for pa.Get() > 0 {
		drained++
	}
	return drained
}

func TestMockServersUDSPortTracking(t *testing.T) {
	pa := port.NewAllocator(40000, 40050, 1, 0)
	servers := NewMockServers(pa)
	defer servers.Close()

	udsPort := servers.UDSPort()
	require.Greater(t, udsPort, 0, "mock UDS port must be allocated")

	params := servers.GetTemplateParams()
	require.Equal(t, udsPort, params[UDSEchoServerPort], "UDSEchoServerPort param must match allocated UDS port")

	// Verify that releasing returns it to allocator
	pa.Release(udsPort)
}

func TestMockServersCloseReleasesUDSPortAndIsIdempotent(t *testing.T) {
	pa := port.NewAllocator(20100, 20115, 1, 0)
	servers := NewMockServers(pa)
	require.NoError(t, servers.Run())

	udsPort := servers.UDSPort()
	require.Greater(t, udsPort, 0)

	udsAddr, ok := servers.GetTemplateParams()[UDSEchoServerAddr].(string)
	require.True(t, ok)
	_, err := os.Stat(udsAddr)
	require.NoError(t, err, "UDS socket file should exist while running")

	// Drain remaining ports so only released udsPort can be reacquired.
	drained := 0
	for pa.Get() > 0 {
		drained++
	}
	require.Positive(t, drained)

	servers.Close()

	_, err = os.Stat(udsAddr)
	require.True(t, os.IsNotExist(err), "UDS socket file should be removed after Close()")

	reacquired := pa.Get()
	require.Equal(t, udsPort, reacquired, "Close() should release udsIndex back to allocator")

	// A second Close() must be a no-op via closeOnce and not prematurely release reacquired port.
	servers.Close()
	require.Zero(t, pa.Get(), "second Close() must not release reacquired udsIndex")

	pa.Release(reacquired)
	require.Equal(t, reacquired, pa.Get())
}

func TestMockServersConcurrentClose(t *testing.T) {
	pa := port.NewAllocator(20120, 20139, 1, 0)
	servers := NewMockServers(pa)
	require.NoError(t, servers.Run())

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			servers.Close()
		})
	}
	close(start)
	wg.Wait()

	// Calling Release again (as Framework.AfterEach does for usedPorts) must be a safe no-op.
	pa.Release(servers.UDSPort())
}

func TestMockServersNilAndZeroValueSafety(t *testing.T) {
	var nilServers *MockServers
	require.NotPanics(t, func() {
		nilServers.Close()
	})
	require.Equal(t, 0, nilServers.UDSPort())
	require.Empty(t, nilServers.GetTemplateParams())
	require.Error(t, nilServers.Run())

	zeroServers := &MockServers{}
	require.NotPanics(t, func() {
		zeroServers.Close()
		zeroServers.Close()
	})
	require.Equal(t, 0, zeroServers.UDSPort())
	require.Empty(t, zeroServers.GetTemplateParams())
	require.Empty(t, zeroServers.GetTemplateParams()[UDSEchoServerAddr])
	require.Error(t, (&MockServers{}).Run())

	// Partial MockServers with allocator and udsIndex set but nil server fields.
	pa := port.NewAllocator(20140, 20145, 1, 0)
	udsIndex := pa.Get()
	require.Greater(t, udsIndex, 0)
	require.Positive(t, drainAllocator(pa))
	partial := &MockServers{
		portAllocator: pa,
		udsIndex:      udsIndex,
	}
	require.NotPanics(t, func() {
		partial.Close()
	})
	require.Equal(t, udsIndex, pa.Get(), "partial MockServers.Close() should release udsIndex")
}

func TestMockServersRepeatedRunReturnsErrorAndCloseDoesNotHang(t *testing.T) {
	pa := port.NewAllocator(20200, 20219, 1, 0)
	servers := NewMockServers(pa)

	udsPort := servers.UDSPort()
	require.Greater(t, udsPort, 0)
	udsAddr, ok := servers.GetTemplateParams()[UDSEchoServerAddr].(string)
	require.True(t, ok)

	require.NoError(t, servers.Run())

	// Repeated Run() must fail cleanly without racing or corrupting running listeners.
	err := servers.Run()
	require.Error(t, err)

	_, statErr := os.Stat(udsAddr)
	require.NoError(t, statErr, "UDS socket should still exist after rejected second Run()")

	// Drain remaining ports to verify Close() still releases udsIndex cleanly and promptly.
	require.Positive(t, drainAllocator(pa))

	closed := make(chan struct{})
	go func() {
		servers.Close()
		close(closed)
	}()

	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("MockServers.Close() hung after repeated Run()")
	}

	_, statErr = os.Stat(udsAddr)
	require.True(t, os.IsNotExist(statErr), "UDS socket should be removed after Close()")
	require.Equal(t, udsPort, pa.Get(), "Close() should release udsIndex after repeated Run()")

	// Run() after Close() must also return an error.
	require.Error(t, servers.Run())
}

func TestMockServersPartialRunFailureRollsBackStartedServers(t *testing.T) {
	t.Run("conflict_on_tcpEchoServer", func(t *testing.T) {
		pa := port.NewAllocator(20220, 20239, 1, 0)
		servers := NewMockServers(pa)
		defer servers.Close()

		params := servers.GetTemplateParams()
		tcpPort, ok := params[TCPEchoServerPort].(int)
		require.True(t, ok)
		udpPort, ok := params[UDPEchoServerPort].(int)
		require.True(t, ok)
		httpPort, ok := params[HTTPSimpleServerPort].(int)
		require.True(t, ok)
		udsAddr, ok := params[UDSEchoServerAddr].(string)
		require.True(t, ok)

		blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort))
		require.NoError(t, err)
		defer func() { _ = blocker.Close() }()

		err = servers.Run()
		require.Error(t, err)

		udpProbe, probeErr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
		require.NoError(t, probeErr, "UDP port should remain unbound after TCP server startup failure")
		_ = udpProbe.Close()

		httpProbe, probeErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", httpPort))
		require.NoError(t, probeErr, "HTTP port should remain unbound after TCP server startup failure")
		_ = httpProbe.Close()

		require.Error(t, servers.Run())

		require.Positive(t, drainAllocator(pa))
		require.NotPanics(t, func() {
			servers.Close()
		})
		_, statErr := os.Stat(udsAddr)
		require.True(t, os.IsNotExist(statErr), "UDS socket file should not exist after Close()")
		require.Equal(t, servers.UDSPort(), pa.Get())
		require.Zero(t, pa.Get())
	})

	t.Run("conflict_on_udpEchoServer", func(t *testing.T) {
		pa := port.NewAllocator(20280, 20299, 1, 0)
		servers := NewMockServers(pa)
		defer servers.Close()

		params := servers.GetTemplateParams()
		tcpPort, ok := params[TCPEchoServerPort].(int)
		require.True(t, ok)
		udpPort, ok := params[UDPEchoServerPort].(int)
		require.True(t, ok)
		udsAddr, ok := params[UDSEchoServerAddr].(string)
		require.True(t, ok)

		blocker, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
		require.NoError(t, err)
		defer func() { _ = blocker.Close() }()

		err = servers.Run()
		require.Error(t, err)

		tcpProbe, probeErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort))
		require.NoError(t, probeErr, "TCP server listener should be closed after UDP partial Run() failure")
		_ = tcpProbe.Close()

		require.Error(t, servers.Run())

		require.Positive(t, drainAllocator(pa))
		require.NotPanics(t, func() {
			servers.Close()
		})
		_, statErr := os.Stat(udsAddr)
		require.True(t, os.IsNotExist(statErr), "UDS socket file should not exist after Close()")
		require.Equal(t, servers.UDSPort(), pa.Get())
		require.Zero(t, pa.Get())
	})

	t.Run("conflict_on_udsEchoServer", func(t *testing.T) {
		pa := port.NewAllocator(20300, 20319, 1, 0)
		servers := NewMockServers(pa)
		defer servers.Close()

		params := servers.GetTemplateParams()
		tcpPort, ok := params[TCPEchoServerPort].(int)
		require.True(t, ok)
		udpPort, ok := params[UDPEchoServerPort].(int)
		require.True(t, ok)
		udsAddr, ok := params[UDSEchoServerAddr].(string)
		require.True(t, ok)

		blocker, err := net.Listen("unix", udsAddr)
		require.NoError(t, err)
		defer func() {
			_ = blocker.Close()
			_ = os.Remove(udsAddr)
		}()

		err = servers.Run()
		require.Error(t, err)

		tcpProbe, probeErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort))
		require.NoError(t, probeErr, "TCP server listener should be closed after UDS partial Run() failure")
		_ = tcpProbe.Close()

		udpProbe, probeErr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
		require.NoError(t, probeErr, "UDP server listener should be closed after UDS partial Run() failure")
		_ = udpProbe.Close()

		require.Error(t, servers.Run())

		require.Positive(t, drainAllocator(pa))
		require.NotPanics(t, func() {
			servers.Close()
		})
		_, statErr := os.Stat(udsAddr)
		require.True(t, os.IsNotExist(statErr), "UDS socket file should be removed after Close()")
		require.Equal(t, servers.UDSPort(), pa.Get())
		require.Zero(t, pa.Get())
	})

	t.Run("conflict_on_httpSimpleServer", func(t *testing.T) {
		pa := port.NewAllocator(20320, 20339, 1, 0)
		servers := NewMockServers(pa)
		defer servers.Close()

		params := servers.GetTemplateParams()
		tcpPort, ok := params[TCPEchoServerPort].(int)
		require.True(t, ok)
		udpPort, ok := params[UDPEchoServerPort].(int)
		require.True(t, ok)
		udsAddr, ok := params[UDSEchoServerAddr].(string)
		require.True(t, ok)
		httpPort, ok := params[HTTPSimpleServerPort].(int)
		require.True(t, ok)

		blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", httpPort))
		require.NoError(t, err)
		defer func() { _ = blocker.Close() }()

		err = servers.Run()
		require.Error(t, err)

		tcpProbe, probeErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort))
		require.NoError(t, probeErr, "TCP server listener should be closed after HTTP partial Run() failure")
		_ = tcpProbe.Close()

		udpProbe, probeErr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
		require.NoError(t, probeErr, "UDP server listener should be closed after HTTP partial Run() failure")
		_ = udpProbe.Close()

		_, statErr := os.Stat(udsAddr)
		require.True(t, os.IsNotExist(statErr), "UDS socket should be removed by rollback before Close()")

		require.Error(t, servers.Run())

		require.Positive(t, drainAllocator(pa))
		require.NotPanics(t, func() {
			servers.Close()
		})
		_, statErr = os.Stat(udsAddr)
		require.True(t, os.IsNotExist(statErr), "UDS socket file should not exist after Close()")
		require.Equal(t, servers.UDSPort(), pa.Get())
		require.Zero(t, pa.Get())
	})
}

func TestMockServersConcurrentRunAndClose(t *testing.T) {
	const iterations = 8
	const runners = 8
	const closers = 8

	for range iterations {
		pa := port.NewAllocator(20240, 20279, 1, 0)
		servers := NewMockServers(pa)
		udsPort := servers.UDSPort()
		require.Greater(t, udsPort, 0)
		udsAddr, ok := servers.GetTemplateParams()[UDSEchoServerAddr].(string)
		require.True(t, ok)

		require.Positive(t, drainAllocator(pa))

		start := make(chan struct{})
		var successCount atomic.Int32
		var errCount atomic.Int32
		var wg sync.WaitGroup

		for range runners {
			wg.Go(func() {
				<-start
				if err := servers.Run(); err != nil {
					errCount.Add(1)
				} else {
					successCount.Add(1)
				}
			})
		}
		for range closers {
			wg.Go(func() {
				<-start
				servers.Close()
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
		case <-time.After(5 * time.Second):
			t.Fatal("concurrent Run/Close deadlocked")
		}

		require.LessOrEqual(t, successCount.Load(), int32(1), "at most one Run() may succeed")
		require.Equal(t, int32(runners), successCount.Load()+errCount.Load())

		servers.Close()
		_, statErr := os.Stat(udsAddr)
		require.True(t, os.IsNotExist(statErr), "UDS socket should be removed after Close()")

		reacquired := pa.Get()
		require.Equal(t, udsPort, reacquired, "udsIndex must be released exactly once")
		require.Zero(t, pa.Get(), "no duplicate release of udsIndex")
	}
}

func TestFrameworkAllocConsecutivePorts(t *testing.T) {
	gomega.RegisterTestingT(t)

	f := &Framework{
		portAllocator: port.NewAllocator(40150, 40169, 1, 0),
		usedPorts:     make(map[string]int),
	}

	ports := f.AllocConsecutivePorts(3)
	require.Len(t, ports, 3)
	require.Equal(t, []int{ports[0], ports[0] + 1, ports[0] + 2}, ports)
	require.Equal(t, ports, f.allocatedPorts)

	for _, p := range f.allocatedPorts {
		f.portAllocator.Release(p)
	}
	f.allocatedPorts = nil

	ports2 := f.AllocConsecutivePorts(3)
	require.Len(t, ports2, 3)
	require.Equal(t, []int{ports2[0], ports2[0] + 1, ports2[0] + 2}, ports2)
}

func TestFrameworkBeforeEachFailureAfterEachReleasesAllPorts(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	const fromPort, toPort = 20340, 20359
	for p := fromPort; p <= toPort; p++ {
		sockDir := filepath.Join(tmpDir, fmt.Sprintf("frp_echo_server_%d.sock", p))
		require.NoError(t, os.MkdirAll(sockDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(sockDir, "keep"), []byte("block"), 0o600))
	}

	pa := port.NewAllocator(fromPort, toPort, 1, 0)
	f := &Framework{
		portAllocator: pa,
		usedPorts:     make(map[string]int),
	}

	var panicked any
	func() {
		defer func() {
			panicked = recover()
		}()
		f.BeforeEach()
	}()
	require.NotNil(t, panicked, "BeforeEach should fail via Failf when MockServers.Run fails")
	require.True(t, f.beforeEachStarted)
	require.Len(t, f.usedPorts, 4, "BeforeEach should register all 4 MockServers ports before Run()")

	expectedPorts := []int{
		f.usedPorts[TCPEchoServerPort],
		f.usedPorts[UDPEchoServerPort],
		f.usedPorts[HTTPSimpleServerPort],
		f.usedPorts[UDSEchoServerPort],
	}
	for _, p := range expectedPorts {
		require.Greater(t, p, 0)
	}

	// Drain any remaining unallocated ports so only ports released by AfterEach can be reacquired.
	_ = drainAllocator(pa)
	require.Zero(t, pa.Get())

	require.NotPanics(t, func() {
		f.AfterEach()
	})
	require.Empty(t, f.usedPorts)

	released := make([]int, 0, 4)
	for range 4 {
		p := pa.Get()
		require.Greater(t, p, 0, "all 4 MockServers ports must be released after AfterEach")
		released = append(released, p)
	}
	require.ElementsMatch(t, expectedPorts, released)
	require.Zero(t, pa.Get())
}
