package framework

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sync"

	"github.com/fatedier/frp/test/e2e/framework/consts"
	"github.com/fatedier/frp/test/e2e/mock/server"
	"github.com/fatedier/frp/test/e2e/mock/server/httpserver"
	"github.com/fatedier/frp/test/e2e/mock/server/streamserver"
	"github.com/fatedier/frp/test/e2e/pkg/port"
)

const (
	TCPEchoServerPort    = "TCPEchoServerPort"
	UDPEchoServerPort    = "UDPEchoServerPort"
	UDSEchoServerPort    = "UDSEchoServerPort"
	UDSEchoServerAddr    = "UDSEchoServerAddr"
	HTTPSimpleServerPort = "HTTPSimpleServerPort"
)

type MockServers struct {
	portAllocator    *port.Allocator
	udsIndex         int
	mu               sync.Mutex
	started          bool
	closed           bool
	closeOnce        sync.Once
	tcpEchoServer    server.Server
	udpEchoServer    server.Server
	udsEchoServer    server.Server
	httpSimpleServer server.Server
}

func NewMockServers(portAllocator *port.Allocator) *MockServers {
	s := &MockServers{portAllocator: portAllocator}
	tcpPort := portAllocator.Get()
	udpPort := portAllocator.Get()
	httpPort := portAllocator.Get()
	s.tcpEchoServer = streamserver.New(streamserver.TCP, streamserver.WithBindPort(tcpPort))
	s.udpEchoServer = streamserver.New(streamserver.UDP, streamserver.WithBindPort(udpPort))
	s.httpSimpleServer = httpserver.New(httpserver.WithBindPort(httpPort),
		httpserver.WithHandler(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			_, _ = w.Write([]byte(consts.TestString))
		})),
	)

	s.udsIndex = portAllocator.Get()
	udsAddr := fmt.Sprintf("%s/frp_echo_server_%d.sock", os.TempDir(), s.udsIndex)
	_ = os.Remove(udsAddr)
	s.udsEchoServer = streamserver.New(streamserver.Unix, streamserver.WithBindAddr(udsAddr))
	return s
}

func (m *MockServers) Run() error {
	if m == nil {
		return errors.New("mock servers is nil")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return errors.New("mock servers already closed")
	}
	if m.started {
		return errors.New("mock servers already started")
	}
	if m.tcpEchoServer == nil || m.udpEchoServer == nil || m.udsEchoServer == nil || m.httpSimpleServer == nil {
		return errors.New("mock servers not initialized")
	}

	m.started = true
	servers := []server.Server{
		m.tcpEchoServer,
		m.udpEchoServer,
		m.udsEchoServer,
		m.httpSimpleServer,
	}
	started := make([]server.Server, 0, len(servers))
	for _, s := range servers {
		if err := s.Run(); err != nil {
			for _, startedServer := range slices.Backward(started) {
				_ = startedServer.Close()
			}
			return err
		}
		started = append(started, s)
	}
	return nil
}

func (m *MockServers) Close() {
	if m == nil {
		return
	}

	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()

	m.closeOnce.Do(func() {
		if m.tcpEchoServer != nil {
			_ = m.tcpEchoServer.Close()
		}
		if m.udpEchoServer != nil {
			_ = m.udpEchoServer.Close()
		}
		if m.udsEchoServer != nil {
			_ = m.udsEchoServer.Close()
			if addr := m.udsEchoServer.BindAddr(); addr != "" {
				_ = os.Remove(addr)
			}
		}
		if m.httpSimpleServer != nil {
			_ = m.httpSimpleServer.Close()
		}
		if m.portAllocator != nil {
			m.portAllocator.Release(m.udsIndex)
		}
	})
}

func (m *MockServers) UDSPort() int {
	if m == nil {
		return 0
	}
	return m.udsIndex
}

func (m *MockServers) GetTemplateParams() map[string]any {
	ret := make(map[string]any)
	if m == nil {
		return ret
	}
	if m.tcpEchoServer != nil {
		ret[TCPEchoServerPort] = m.tcpEchoServer.BindPort()
	}
	if m.udpEchoServer != nil {
		ret[UDPEchoServerPort] = m.udpEchoServer.BindPort()
	}
	if m.udsIndex > 0 {
		ret[UDSEchoServerPort] = m.udsIndex
	}
	if m.udsEchoServer != nil {
		ret[UDSEchoServerAddr] = m.udsEchoServer.BindAddr()
	}
	if m.httpSimpleServer != nil {
		ret[HTTPSimpleServerPort] = m.httpSimpleServer.BindPort()
	}
	return ret
}
