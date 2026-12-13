package framework

import (
	"encoding/binary"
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

func TestMockServersSTUNPortTracking(t *testing.T) {
	pa := port.NewAllocator(40060, 40110, 1, 0)
	servers := NewMockServers(pa)
	defer servers.Close()

	params := servers.GetTemplateParams()
	tcpPort, ok := params[TCPEchoServerPort].(int)
	require.True(t, ok)
	udpPort, ok := params[UDPEchoServerPort].(int)
	require.True(t, ok)
	httpPort, ok := params[HTTPSimpleServerPort].(int)
	require.True(t, ok)
	udsPort := servers.UDSPort()
	stunPrimaryPort, ok := params[STUNServerPort].(int)
	require.True(t, ok)
	stunAltPort := servers.stunAlternatePort

	require.Greater(t, stunPrimaryPort, 0)
	require.Greater(t, stunAltPort, 0)

	allPorts := []int{tcpPort, udpPort, httpPort, udsPort, stunPrimaryPort, stunAltPort}
	seen := make(map[int]struct{}, len(allPorts))
	for _, p := range allPorts {
		require.Greater(t, p, 0)
		_, dup := seen[p]
		require.False(t, dup, "duplicate port allocated: %d", p)
		seen[p] = struct{}{}
	}

	require.NoError(t, servers.Run())

	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	defer func() { _ = clientConn.Close() }()

	sendBinding := func(targetPort int, txByte byte) []byte {
		req := make([]byte, 20)
		binary.BigEndian.PutUint16(req[0:2], 0x0001)
		binary.BigEndian.PutUint16(req[2:4], 0)
		binary.BigEndian.PutUint32(req[4:8], 0x2112a442)
		for i := 8; i < 20; i++ {
			req[i] = txByte
		}
		_, writeErr := clientConn.WriteToUDP(req, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: targetPort})
		require.NoError(t, writeErr)

		buf := make([]byte, 256)
		require.NoError(t, clientConn.SetReadDeadline(time.Now().Add(2*time.Second)))
		n, _, readErr := clientConn.ReadFromUDP(buf)
		require.NoError(t, readErr)
		return buf[:n]
	}

	primaryResp := sendBinding(stunPrimaryPort, 0x11)
	require.Equal(t, uint16(0x0101), binary.BigEndian.Uint16(primaryResp[0:2]))
	// Primary response has XOR-MAPPED-ADDRESS (12B) + OTHER-ADDRESS (12B) = 24B attrs
	require.Equal(t, 20+24, len(primaryResp))
	otherAttrType := binary.BigEndian.Uint16(primaryResp[32:34])
	require.Equal(t, uint16(0x802c), otherAttrType)
	otherPort := int(binary.BigEndian.Uint16(primaryResp[38:40]))
	require.Equal(t, stunAltPort, otherPort)

	altResp := sendBinding(stunAltPort, 0x22)
	require.Equal(t, uint16(0x0101), binary.BigEndian.Uint16(altResp[0:2]))
	// Alternate response has XOR-MAPPED-ADDRESS (12B) only
	require.Equal(t, 20+12, len(altResp))
}

func TestMockServersCloseReleasesUDSPortAndIsIdempotent(t *testing.T) {
	pa := port.NewAllocator(20100, 20115, 1, 0)
	servers := NewMockServers(pa)
	require.NoError(t, servers.Run())

	udsPort := servers.UDSPort()
	require.Greater(t, udsPort, 0)
	stunPrimaryPort, ok := servers.GetTemplateParams()[STUNServerPort].(int)
	require.True(t, ok)
	stunAltPort := servers.stunAlternatePort
	require.Greater(t, stunPrimaryPort, 0)
	require.Greater(t, stunAltPort, 0)

	udsAddr, ok := servers.GetTemplateParams()[UDSEchoServerAddr].(string)
	require.True(t, ok)
	_, err := os.Stat(udsAddr)
	require.NoError(t, err, "UDS socket file should exist while running")

	// Drain remaining ports so only ports released by Close() can be reacquired.
	drained := drainAllocator(pa)
	require.Positive(t, drained)

	servers.Close()

	_, err = os.Stat(udsAddr)
	require.True(t, os.IsNotExist(err), "UDS socket file should be removed after Close()")

	reacquired := []int{pa.Get(), pa.Get(), pa.Get()}
	require.ElementsMatch(t, []int{udsPort, stunPrimaryPort, stunAltPort}, reacquired,
		"Close() should release udsIndex, stunPrimaryPort, and stunAlternatePort back to allocator")

	// A second Close() must be a no-op via closeOnce and not prematurely release reacquired ports.
	servers.Close()
	require.Zero(t, pa.Get(), "second Close() must not release reacquired ports")

	for _, p := range reacquired {
		pa.Release(p)
	}
	reacquiredAgain := []int{pa.Get(), pa.Get(), pa.Get()}
	require.ElementsMatch(t, reacquired, reacquiredAgain)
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
	pa.Release(servers.stunPrimaryPort)
	pa.Release(servers.stunAlternatePort)
}

func TestMockServersNilAndZeroValueSafety(t *testing.T) {
	var nilServers *MockServers
	require.NotPanics(t, func() {
		nilServers.Close()
	})
	require.Equal(t, 0, nilServers.UDSPort())
	require.Empty(t, nilServers.GetTemplateParams())
	require.NotContains(t, nilServers.GetTemplateParams(), STUNServerPort)
	require.Error(t, nilServers.Run())

	zeroServers := &MockServers{}
	require.NotPanics(t, func() {
		zeroServers.Close()
		zeroServers.Close()
	})
	require.Equal(t, 0, zeroServers.UDSPort())
	require.Empty(t, zeroServers.GetTemplateParams())
	require.Empty(t, zeroServers.GetTemplateParams()[UDSEchoServerAddr])
	require.NotContains(t, zeroServers.GetTemplateParams(), STUNServerPort)
	require.Error(t, (&MockServers{}).Run())

	// Partial MockServers with allocator and udsIndex set but nil server fields.
	pa := port.NewAllocator(20140, 20149, 1, 0)
	udsIndex := pa.Get()
	stunPrimary := pa.Get()
	stunAlt := pa.Get()
	require.Greater(t, udsIndex, 0)
	require.Greater(t, stunPrimary, 0)
	require.Greater(t, stunAlt, 0)
	require.Positive(t, drainAllocator(pa))
	partial := &MockServers{
		portAllocator:     pa,
		udsIndex:          udsIndex,
		stunPrimaryPort:   stunPrimary,
		stunAlternatePort: stunAlt,
	}
	require.NotPanics(t, func() {
		partial.Close()
	})
	reacquired := []int{pa.Get(), pa.Get(), pa.Get()}
	require.ElementsMatch(t, []int{udsIndex, stunPrimary, stunAlt}, reacquired,
		"partial MockServers.Close() should release udsIndex, stunPrimaryPort, and stunAlternatePort")
	require.Zero(t, pa.Get())
}

func TestMockServersRepeatedRunReturnsErrorAndCloseDoesNotHang(t *testing.T) {
	pa := port.NewAllocator(20200, 20219, 1, 0)
	servers := NewMockServers(pa)

	udsPort := servers.UDSPort()
	require.Greater(t, udsPort, 0)
	stunPrimaryPort, ok := servers.GetTemplateParams()[STUNServerPort].(int)
	require.True(t, ok)
	stunAltPort := servers.stunAlternatePort
	udsAddr, ok := servers.GetTemplateParams()[UDSEchoServerAddr].(string)
	require.True(t, ok)

	require.NoError(t, servers.Run())

	// Repeated Run() must fail cleanly without racing or corrupting running listeners.
	err := servers.Run()
	require.Error(t, err)

	_, statErr := os.Stat(udsAddr)
	require.NoError(t, statErr, "UDS socket should still exist after rejected second Run()")

	// Drain remaining ports to verify Close() still releases tracked ports cleanly and promptly.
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
	reacquired := []int{pa.Get(), pa.Get(), pa.Get()}
	require.ElementsMatch(t, []int{udsPort, stunPrimaryPort, stunAltPort}, reacquired,
		"Close() should release udsIndex, stunPrimaryPort, and stunAlternatePort after repeated Run()")
	require.Zero(t, pa.Get())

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
		stunPrimaryPort, ok := params[STUNServerPort].(int)
		require.True(t, ok)
		stunAltPort := servers.stunAlternatePort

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

		stunPrimaryProbe, probeErr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", stunPrimaryPort))
		require.NoError(t, probeErr, "STUN primary port should remain unbound after TCP server startup failure")
		_ = stunPrimaryProbe.Close()

		stunAltProbe, probeErr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", stunAltPort))
		require.NoError(t, probeErr, "STUN alternate port should remain unbound after TCP server startup failure")
		_ = stunAltProbe.Close()

		require.Error(t, servers.Run())

		require.Positive(t, drainAllocator(pa))
		require.NotPanics(t, func() {
			servers.Close()
		})
		_, statErr := os.Stat(udsAddr)
		require.True(t, os.IsNotExist(statErr), "UDS socket file should not exist after Close()")
		reacquired := []int{pa.Get(), pa.Get(), pa.Get()}
		require.ElementsMatch(t, []int{servers.UDSPort(), stunPrimaryPort, stunAltPort}, reacquired)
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
		stunPrimaryPort, ok := params[STUNServerPort].(int)
		require.True(t, ok)
		stunAltPort := servers.stunAlternatePort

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
		reacquired := []int{pa.Get(), pa.Get(), pa.Get()}
		require.ElementsMatch(t, []int{servers.UDSPort(), stunPrimaryPort, stunAltPort}, reacquired)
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
		stunPrimaryPort, ok := params[STUNServerPort].(int)
		require.True(t, ok)
		stunAltPort := servers.stunAlternatePort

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
		reacquired := []int{pa.Get(), pa.Get(), pa.Get()}
		require.ElementsMatch(t, []int{servers.UDSPort(), stunPrimaryPort, stunAltPort}, reacquired)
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
		stunPrimaryPort, ok := params[STUNServerPort].(int)
		require.True(t, ok)
		stunAltPort := servers.stunAlternatePort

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
		reacquired := []int{pa.Get(), pa.Get(), pa.Get()}
		require.ElementsMatch(t, []int{servers.UDSPort(), stunPrimaryPort, stunAltPort}, reacquired)
		require.Zero(t, pa.Get())
	})

	t.Run("conflict_on_stunPrimaryPort", func(t *testing.T) {
		pa := port.NewAllocator(20360, 20379, 1, 0)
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
		stunPrimaryPort, ok := params[STUNServerPort].(int)
		require.True(t, ok)
		stunAltPort := servers.stunAlternatePort

		blocker, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", stunPrimaryPort))
		require.NoError(t, err)
		defer func() { _ = blocker.Close() }()

		err = servers.Run()
		require.Error(t, err)

		tcpProbe, probeErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort))
		require.NoError(t, probeErr, "TCP server listener should be closed after STUN primary failure")
		_ = tcpProbe.Close()

		udpProbe, probeErr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
		require.NoError(t, probeErr, "UDP server listener should be closed after STUN primary failure")
		_ = udpProbe.Close()

		httpProbe, probeErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", httpPort))
		require.NoError(t, probeErr, "HTTP server listener should be closed after STUN primary failure")
		_ = httpProbe.Close()

		_, statErr := os.Stat(udsAddr)
		require.True(t, os.IsNotExist(statErr), "UDS socket should be removed by rollback before Close()")

		altProbe, probeErr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", stunAltPort))
		require.NoError(t, probeErr, "STUN alternate port should remain unbound after STUN primary failure")
		_ = altProbe.Close()

		require.Error(t, servers.Run())

		// Release the external blocker before reacquiring stunPrimaryPort from the allocator,
		// since pa.Get() verifies OS port availability.
		_ = blocker.Close()

		require.Positive(t, drainAllocator(pa))
		require.NotPanics(t, func() {
			servers.Close()
		})
		reacquired := []int{pa.Get(), pa.Get(), pa.Get()}
		require.ElementsMatch(t, []int{servers.UDSPort(), stunPrimaryPort, stunAltPort}, reacquired)
		require.Zero(t, pa.Get())
	})

	t.Run("conflict_on_stunAlternatePort", func(t *testing.T) {
		pa := port.NewAllocator(20380, 20399, 1, 0)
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
		stunPrimaryPort, ok := params[STUNServerPort].(int)
		require.True(t, ok)
		stunAltPort := servers.stunAlternatePort

		blocker, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", stunAltPort))
		require.NoError(t, err)
		defer func() { _ = blocker.Close() }()

		err = servers.Run()
		require.Error(t, err)

		// Probe STUN primary port to prove stunserver rolled back its primary socket.
		primaryProbe, probeErr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", stunPrimaryPort))
		require.NoError(t, probeErr, "STUN primary socket must be rolled back when alternate bind fails")
		_ = primaryProbe.Close()

		tcpProbe, probeErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort))
		require.NoError(t, probeErr, "TCP server listener should be closed after STUN alternate failure")
		_ = tcpProbe.Close()

		udpProbe, probeErr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
		require.NoError(t, probeErr, "UDP server listener should be closed after STUN alternate failure")
		_ = udpProbe.Close()

		httpProbe, probeErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", httpPort))
		require.NoError(t, probeErr, "HTTP server listener should be closed after STUN alternate failure")
		_ = httpProbe.Close()

		_, statErr := os.Stat(udsAddr)
		require.True(t, os.IsNotExist(statErr), "UDS socket should be removed by rollback before Close()")

		require.Error(t, servers.Run())

		// Release the external blocker before reacquiring stunAlternatePort from the allocator.
		_ = blocker.Close()

		require.Positive(t, drainAllocator(pa))
		require.NotPanics(t, func() {
			servers.Close()
		})
		reacquired := []int{pa.Get(), pa.Get(), pa.Get()}
		require.ElementsMatch(t, []int{servers.UDSPort(), stunPrimaryPort, stunAltPort}, reacquired)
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
		stunPrimaryPort, ok := servers.GetTemplateParams()[STUNServerPort].(int)
		require.True(t, ok)
		stunAltPort := servers.stunAlternatePort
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

		reacquired := []int{pa.Get(), pa.Get(), pa.Get()}
		require.ElementsMatch(t, []int{udsPort, stunPrimaryPort, stunAltPort}, reacquired,
			"udsIndex, stunPrimaryPort, and stunAlternatePort must be released exactly once")
		require.Zero(t, pa.Get(), "no duplicate release of MockServers ports")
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
	require.Len(t, f.usedPorts, 5, "BeforeEach should register all 5 MockServers usedPorts before Run()")

	expectedPorts := []int{
		f.usedPorts[TCPEchoServerPort],
		f.usedPorts[UDPEchoServerPort],
		f.usedPorts[HTTPSimpleServerPort],
		f.usedPorts[UDSEchoServerPort],
		f.usedPorts[STUNServerPort],
		f.mockServers.stunAlternatePort,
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

	released := make([]int, 0, 6)
	for range 6 {
		p := pa.Get()
		require.Greater(t, p, 0, "all 6 MockServers ports must be released after AfterEach")
		released = append(released, p)
	}
	require.ElementsMatch(t, expectedPorts, released)
	require.Zero(t, pa.Get())
}

func TestFrameworkBeforeEachRegistersSTUNServerPortAndAfterEachReleasesBothPorts(t *testing.T) {
	gomega.RegisterTestingT(t)

	// Use a short temporary directory so the Unix domain socket path stays within sun_path limits.
	tmpDir, err := os.MkdirTemp("", "frp-e2e-fw-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	t.Setenv("TMPDIR", tmpDir)

	pa := port.NewAllocator(20400, 20419, 1, 0)
	f := &Framework{
		portAllocator: pa,
		usedPorts:     make(map[string]int),
	}

	f.BeforeEach()
	require.Len(t, f.usedPorts, 5)

	stunPrimary := f.PortByName(STUNServerPort)
	require.Greater(t, stunPrimary, 0)
	require.Equal(t, f.mockServers.GetTemplateParams()[STUNServerPort], stunPrimary)
	stunAlt := f.mockServers.stunAlternatePort
	require.Greater(t, stunAlt, 0)
	require.NotEqual(t, stunPrimary, stunAlt)

	expectedPorts := []int{
		f.usedPorts[TCPEchoServerPort],
		f.usedPorts[UDPEchoServerPort],
		f.usedPorts[HTTPSimpleServerPort],
		f.usedPorts[UDSEchoServerPort],
		stunPrimary,
		stunAlt,
	}

	_ = drainAllocator(pa)
	require.Zero(t, pa.Get())

	f.AfterEach()
	require.Empty(t, f.usedPorts)

	released := make([]int, 0, 6)
	for range 6 {
		p := pa.Get()
		require.Greater(t, p, 0)
		released = append(released, p)
	}
	require.ElementsMatch(t, expectedPorts, released)
	require.Zero(t, pa.Get())

	// Both primary and alternate UDP ports must be immediately rebindable.
	primaryProbe, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", stunPrimary))
	require.NoError(t, err)
	_ = primaryProbe.Close()

	altProbe, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", stunAlt))
	require.NoError(t, err)
	_ = altProbe.Close()
}
