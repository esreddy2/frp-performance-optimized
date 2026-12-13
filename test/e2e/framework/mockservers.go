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
	"github.com/fatedier/frp/test/e2e/mock/server/stunserver"
	"github.com/fatedier/frp/test/e2e/pkg/port"
)

const (
	TCPEchoServerPort    = "TCPEchoServerPort"
	UDPEchoServerPort    = "UDPEchoServerPort"
	UDSEchoServerPort    = "UDSEchoServerPort"
	UDSEchoServerAddr    = "UDSEchoServerAddr"
	HTTPSimpleServerPort = "HTTPSimpleServerPort"
	STUNServerPort       = "STUNServerPort"
)

type MockServers struct {
	portAllocator     *port.Allocator
	udsIndex          int
	stunPrimaryPort   int
	stunAlternatePort int
	mu                sync.Mutex
	started           bool
	closed            bool
	closeOnce         sync.Once
	tcpEchoServer     server.Server
	udpEchoServer     server.Server
	udsEchoServer     server.Server
	httpSimpleServer  server.Server
	stunServer        *stunserver.Server
}

func NewMockServers(portAllocator *port.Allocator) *MockServers {
	if portAllocator == nil {
		return &MockServers{}
	}
	s := &MockServers{portAllocator: portAllocator}
	tcpPort := portAllocator.Get()
	udpPort := portAllocator.Get()
	httpPort := portAllocator.Get()
	udsIndex := portAllocator.Get()
	stunPrimaryPort := portAllocator.Get()
	stunAlternatePort := portAllocator.Get()
	if tcpPort <= 0 || udpPort <= 0 || httpPort <= 0 || udsIndex <= 0 || stunPrimaryPort <= 0 || stunAlternatePort <= 0 {
		for _, p := range []int{tcpPort, udpPort, httpPort, udsIndex, stunPrimaryPort, stunAlternatePort} {
			portAllocator.Release(p)
		}
		return s
	}

	s.tcpEchoServer = streamserver.New(streamserver.TCP, streamserver.WithBindPort(tcpPort))
	s.udpEchoServer = streamserver.New(streamserver.UDP, streamserver.WithBindPort(udpPort))
	s.httpSimpleServer = httpserver.New(httpserver.WithBindPort(httpPort),
		httpserver.WithHandler(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			_, _ = w.Write([]byte(consts.TestString))
		})),
	)

	s.udsIndex = udsIndex
	udsAddr := fmt.Sprintf("%s/frp_echo_server_%d.sock", os.TempDir(), s.udsIndex)
	_ = os.Remove(udsAddr)
	s.udsEchoServer = streamserver.New(streamserver.Unix, streamserver.WithBindAddr(udsAddr))

	s.stunPrimaryPort = stunPrimaryPort
	s.stunAlternatePort = stunAlternatePort
	s.stunServer = stunserver.New(
		stunserver.WithBindPort(s.stunPrimaryPort),
		stunserver.WithAlternatePort(s.stunAlternatePort),
	)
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
	if m.tcpEchoServer == nil || m.udpEchoServer == nil || m.udsEchoServer == nil || m.httpSimpleServer == nil || m.stunServer == nil {
		return errors.New("mock servers not initialized")
	}

	m.started = true
	servers := []server.Server{
		m.tcpEchoServer,
		m.udpEchoServer,
		m.udsEchoServer,
		m.httpSimpleServer,
		m.stunServer,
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
		primaryPort := m.stunPrimaryPort
		alternatePort := m.stunAlternatePort
		if m.stunServer != nil {
			_ = m.stunServer.Close()
			if primaryPort <= 0 {
				primaryPort = m.stunServer.BindPort()
			}
			if alternatePort <= 0 {
				alternatePort = m.stunServer.AlternatePort()
			}
		}
		if m.portAllocator != nil {
			m.portAllocator.Release(m.udsIndex)
			m.portAllocator.Release(primaryPort)
			m.portAllocator.Release(alternatePort)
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
	if m.stunServer != nil {
		if port := m.stunServer.BindPort(); port > 0 {
			ret[STUNServerPort] = port
		}
	}
	return ret
}
