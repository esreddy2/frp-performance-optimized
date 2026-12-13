package stunserver

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/fatedier/frp/test/e2e/mock/server"
)

const (
	stunHeaderSize        = 20
	stunTransactionIDSize = 12
	stunAttrHeaderSize    = 4
	stunAttrAlignment     = 4

	stunMagicCookie uint32 = 0x2112a442

	stunBindingRequest uint16 = 0x0001
	stunBindingSuccess uint16 = 0x0101

	stunAttrXORMappedAddress uint16 = 0x0020
	stunAttrOtherAddress     uint16 = 0x802c

	stunAddrFamilyIPv4 byte = 0x01
	stunAddrFamilyIPv6 byte = 0x02

	maxUDPPacketSize = 64 * 1024
	defaultBindAddr  = "127.0.0.1"
)

var _ server.Server = (*Server)(nil)

type Server struct {
	mu            sync.Mutex
	bindAddr      string
	bindPort      int
	alternatePort int
	otherAddr     string

	primaryConn   *net.UDPConn
	alternateConn *net.UDPConn

	started    bool
	closed     bool
	closedFlag atomic.Bool
	wg         sync.WaitGroup
}

type Option func(*Server) *Server

func New(options ...Option) *Server {
	s := &Server{
		bindAddr: defaultBindAddr,
	}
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

func WithAlternatePort(port int) Option {
	return func(s *Server) *Server {
		s.alternatePort = port
		return s
	}
}

func (s *Server) Run() error {
	if s == nil {
		return errors.New("stun server is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return errors.New("stun server already closed")
	}
	if s.started {
		return errors.New("stun server already running")
	}
	if s.bindPort < 0 || s.bindPort > 65535 {
		return fmt.Errorf("invalid stun primary bind port: %d", s.bindPort)
	}
	if s.alternatePort < 0 || s.alternatePort > 65535 {
		return fmt.Errorf("invalid stun alternate bind port: %d", s.alternatePort)
	}

	bindAddr := s.bindAddr
	if bindAddr == "" {
		bindAddr = defaultBindAddr
	}

	primaryUDPAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(bindAddr, strconv.Itoa(s.bindPort)))
	if err != nil {
		return err
	}
	if primaryUDPAddr.IP == nil || primaryUDPAddr.IP.IsUnspecified() {
		return fmt.Errorf("stun server bind address must be a specific IP, got %q", bindAddr)
	}

	primaryConn, err := net.ListenUDP("udp", primaryUDPAddr)
	if err != nil {
		return err
	}
	actualPrimary, ok := primaryConn.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = primaryConn.Close()
		return fmt.Errorf("unexpected primary local addr type: %T", primaryConn.LocalAddr())
	}

	altListenAddr := &net.UDPAddr{
		IP:   append(net.IP(nil), actualPrimary.IP...),
		Port: s.alternatePort,
		Zone: actualPrimary.Zone,
	}
	alternateConn, err := net.ListenUDP("udp", altListenAddr)
	if err != nil {
		_ = primaryConn.Close()
		return err
	}
	actualAlternate, ok := alternateConn.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = alternateConn.Close()
		_ = primaryConn.Close()
		return fmt.Errorf("unexpected alternate local addr type: %T", alternateConn.LocalAddr())
	}

	if s.bindAddr == "" {
		s.bindAddr = bindAddr
	}
	s.bindPort = actualPrimary.Port
	s.alternatePort = actualAlternate.Port
	s.otherAddr = actualAlternate.String()
	s.primaryConn = primaryConn
	s.alternateConn = alternateConn
	s.started = true

	altAddrCopy := &net.UDPAddr{
		IP:   append(net.IP(nil), actualAlternate.IP...),
		Port: actualAlternate.Port,
		Zone: actualAlternate.Zone,
	}
	s.wg.Go(func() {
		s.serve(primaryConn, altAddrCopy)
	})
	s.wg.Go(func() {
		s.serve(alternateConn, nil)
	})

	return nil
}

func (s *Server) Close() error {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.closedFlag.Store(true)
	primary := s.primaryConn
	alternate := s.alternateConn
	s.mu.Unlock()

	var closeErrs []error
	if primary != nil {
		if err := primary.Close(); err != nil {
			closeErrs = append(closeErrs, err)
		}
	}
	if alternate != nil {
		if err := alternate.Close(); err != nil {
			closeErrs = append(closeErrs, err)
		}
	}

	s.wg.Wait()
	return errors.Join(closeErrs...)
}

func (s *Server) BindAddr() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bindAddr
}

func (s *Server) BindPort() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bindPort
}

func (s *Server) AlternatePort() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.alternatePort
}

func (s *Server) OtherAddr() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.otherAddr
}

func (s *Server) serve(conn *net.UDPConn, otherAddr *net.UDPAddr) {
	buf := make([]byte, maxUDPPacketSize)
	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if remoteAddr == nil {
			continue
		}
		txID, ok := parseBindingRequest(buf[:n])
		if !ok {
			continue
		}
		resp, ok := buildBindingSuccessResponse(txID, remoteAddr, otherAddr)
		if !ok {
			continue
		}
		if _, err := conn.WriteToUDP(resp, remoteAddr); err != nil {
			if s.closedFlag.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
		}
	}
}

func parseBindingRequest(pkt []byte) ([stunTransactionIDSize]byte, bool) {
	var txID [stunTransactionIDSize]byte
	if len(pkt) < stunHeaderSize {
		return txID, false
	}

	msgType := binary.BigEndian.Uint16(pkt[0:2])
	if msgType&0xc000 != 0 || msgType != stunBindingRequest {
		return txID, false
	}

	declaredLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if declaredLen%stunAttrAlignment != 0 || len(pkt) != stunHeaderSize+declaredLen {
		return txID, false
	}

	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		return txID, false
	}

	attrs := pkt[stunHeaderSize:]
	for offset := 0; offset < len(attrs); {
		if offset+stunAttrHeaderSize > len(attrs) {
			return txID, false
		}
		valLen := int(binary.BigEndian.Uint16(attrs[offset+2 : offset+4]))
		paddedLen := (valLen + stunAttrAlignment - 1) &^ (stunAttrAlignment - 1)
		if offset+stunAttrHeaderSize+paddedLen > len(attrs) {
			return txID, false
		}
		offset += stunAttrHeaderSize + paddedLen
	}

	copy(txID[:], pkt[8:stunHeaderSize])
	return txID, true
}

func buildBindingSuccessResponse(txID [stunTransactionIDSize]byte, mappedAddr, otherAddr *net.UDPAddr) ([]byte, bool) {
	mappedVal, ok := encodeAddressAttrValue(mappedAddr, txID, true)
	if !ok {
		return nil, false
	}

	var otherVal []byte
	if otherAddr != nil {
		otherVal, ok = encodeAddressAttrValue(otherAddr, txID, false)
		if !ok {
			return nil, false
		}
	}

	attrsLen := stunAttrHeaderSize + len(mappedVal)
	if len(otherVal) > 0 {
		attrsLen += stunAttrHeaderSize + len(otherVal)
	}

	resp := make([]byte, stunHeaderSize+attrsLen)
	binary.BigEndian.PutUint16(resp[0:2], stunBindingSuccess)
	binary.BigEndian.PutUint16(resp[2:4], uint16(attrsLen))
	binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
	copy(resp[8:stunHeaderSize], txID[:])

	offset := stunHeaderSize
	binary.BigEndian.PutUint16(resp[offset:offset+2], stunAttrXORMappedAddress)
	binary.BigEndian.PutUint16(resp[offset+2:offset+4], uint16(len(mappedVal)))
	copy(resp[offset+stunAttrHeaderSize:], mappedVal)
	offset += stunAttrHeaderSize + len(mappedVal)

	if len(otherVal) > 0 {
		binary.BigEndian.PutUint16(resp[offset:offset+2], stunAttrOtherAddress)
		binary.BigEndian.PutUint16(resp[offset+2:offset+4], uint16(len(otherVal)))
		copy(resp[offset+stunAttrHeaderSize:], otherVal)
	}

	return resp, true
}

func encodeAddressAttrValue(addr *net.UDPAddr, txID [stunTransactionIDSize]byte, xor bool) ([]byte, bool) {
	if addr == nil || addr.IP == nil || addr.Port < 0 || addr.Port > 65535 {
		return nil, false
	}

	var (
		family  byte
		ipBytes []byte
	)
	if ip4 := addr.IP.To4(); ip4 != nil {
		family = stunAddrFamilyIPv4
		ipBytes = ip4
	} else if ip16 := addr.IP.To16(); ip16 != nil {
		family = stunAddrFamilyIPv6
		ipBytes = ip16
	} else {
		return nil, false
	}

	val := make([]byte, 4+len(ipBytes))
	val[0] = 0x00
	val[1] = family

	port := uint16(addr.Port)
	if xor {
		port ^= uint16(stunMagicCookie >> 16)
	}
	binary.BigEndian.PutUint16(val[2:4], port)
	copy(val[4:], ipBytes)

	if xor {
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
		copy(mask[4:16], txID[:])
		for i := range ipBytes {
			val[4+i] ^= mask[i]
		}
	}

	return val, true
}
