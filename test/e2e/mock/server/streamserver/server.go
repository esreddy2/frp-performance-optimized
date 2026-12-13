package streamserver

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"

	libnet "github.com/fatedier/frp/pkg/util/net"
	"github.com/fatedier/frp/test/e2e/pkg/rpc"
)

type Type string

const (
	TCP  Type = "tcp"
	UDP  Type = "udp"
	Unix Type = "unix"
)

type Server struct {
	netType     Type
	bindAddr    string
	bindPort    int
	respContent []byte

	handler func(net.Conn)

	l       net.Listener
	connsMu sync.Mutex
	conns   map[net.Conn]struct{}
	wg      sync.WaitGroup
	closed  bool
}

type Option func(*Server) *Server

func New(netType Type, options ...Option) *Server {
	s := &Server{
		netType:  netType,
		bindAddr: "127.0.0.1",
		conns:    make(map[net.Conn]struct{}),
	}
	s.handler = s.handle

	for _, option := range options {
		if option == nil {
			continue
		}
		if updated := option(s); updated != nil {
			s = updated
		}
	}
	return s
}

func WithBindAddr(addr string) Option {
	return func(s *Server) *Server {
		s.bindAddr = addr
		return s
	}
}

func WithBindPort(port int) Option {
	return func(s *Server) *Server {
		s.bindPort = port
		return s
	}
}

func WithRespContent(content []byte) Option {
	return func(s *Server) *Server {
		s.respContent = content
		return s
	}
}

func WithCustomHandler(handler func(net.Conn)) Option {
	return func(s *Server) *Server {
		s.handler = handler
		return s
	}
}

func (s *Server) Run() error {
	if s == nil {
		return fmt.Errorf("stream server is nil")
	}

	s.connsMu.Lock()
	defer s.connsMu.Unlock()

	if s.closed {
		return fmt.Errorf("stream server already closed")
	}
	if s.l != nil {
		return fmt.Errorf("stream server already running")
	}
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{})
	}
	if s.handler == nil {
		s.handler = s.handle
	}

	if err := s.initListener(); err != nil {
		return err
	}

	ln := s.l
	s.wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.connsMu.Lock()
			if s.closed {
				s.connsMu.Unlock()
				_ = c.Close()
				return
			}
			s.conns[c] = struct{}{}
			s.connsMu.Unlock()

			s.wg.Go(func() {
				defer func() {
					s.connsMu.Lock()
					delete(s.conns, c)
					s.connsMu.Unlock()
				}()
				s.handler(c)
			})
		}
	})
	return nil
}

func (s *Server) Close() error {
	if s == nil {
		return nil
	}

	s.connsMu.Lock()
	if s.closed {
		s.connsMu.Unlock()
		return nil
	}
	s.closed = true
	var err error
	if s.l != nil {
		err = s.l.Close()
	}
	for c := range s.conns {
		_ = c.Close()
	}
	s.connsMu.Unlock()

	s.wg.Wait()
	return err
}

func (s *Server) initListener() error {
	var (
		l   net.Listener
		err error
	)
	switch s.netType {
	case TCP:
		l, err = net.Listen("tcp", net.JoinHostPort(s.bindAddr, strconv.Itoa(s.bindPort)))
	case UDP:
		var udpLn *libnet.UDPListener
		udpLn, err = libnet.ListenUDP(s.bindAddr, s.bindPort)
		if err == nil && udpLn != nil {
			l = udpLn
		}
	case Unix:
		l, err = net.Listen("unix", s.bindAddr)
	default:
		return fmt.Errorf("unknown server type: %s", s.netType)
	}
	if err != nil {
		s.l = nil
		return err
	}
	if l == nil {
		s.l = nil
		return fmt.Errorf("listener is nil for server type: %s", s.netType)
	}
	s.l = l
	switch addr := l.Addr().(type) {
	case *net.TCPAddr:
		s.bindPort = addr.Port
	case *net.UDPAddr:
		s.bindPort = addr.Port
	}
	return nil
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()

	var reader io.Reader = c
	if s.netType == UDP {
		reader = bufio.NewReader(c)
	}
	for {
		buf, err := rpc.ReadBytes(reader)
		if err != nil {
			return
		}

		if len(s.respContent) > 0 {
			buf = s.respContent
		}
		_, _ = rpc.WriteBytes(c, buf)
	}
}

func (s *Server) BindAddr() string {
	if s == nil {
		return ""
	}
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	return s.bindAddr
}

func (s *Server) BindPort() int {
	if s == nil {
		return 0
	}
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	return s.bindPort
}
