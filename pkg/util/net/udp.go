// Copyright 2017 fatedier, fatedier@gmail.com
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package net

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/fatedier/golib/pool"
)

type UDPPacket struct {
	Buf        []byte
	LocalAddr  net.Addr
	RemoteAddr net.Addr
}

type FakeUDPConn struct {
	l *UDPListener

	localAddr  net.Addr
	remoteAddr net.Addr
	packets    chan []byte
	closeFlag  bool

	unread []byte
	readMu sync.Mutex

	lastActive time.Time
	mu         sync.RWMutex

	accepted bool
	notified bool

	idleMu    sync.Mutex
	idleTimer *time.Timer
}

func NewFakeUDPConn(l *UDPListener, laddr, raddr net.Addr) *FakeUDPConn {
	fc := &FakeUDPConn{
		l:          l,
		localAddr:  laddr,
		remoteAddr: raddr,
		packets:    make(chan []byte, 20),
	}
	fc.lastActive = time.Now()
	fc.resetIdleTimer()
	return fc
}

func (c *FakeUDPConn) resetIdleTimer() {
	c.idleMu.Lock()
	defer c.idleMu.Unlock()
	if c.idleTimer != nil {
		c.idleTimer.Stop()
	}
	c.idleTimer = time.AfterFunc(10*time.Second, func() {
		c.Close()
	})
}

func (c *FakeUDPConn) stopIdleTimer() {
	c.idleMu.Lock()
	defer c.idleMu.Unlock()
	if c.idleTimer != nil {
		c.idleTimer.Stop()
		c.idleTimer = nil
	}
}

func (c *FakeUDPConn) touch() {
	c.mu.Lock()
	if c.closeFlag {
		c.mu.Unlock()
		return
	}
	c.lastActive = time.Now()
	c.resetIdleTimer()
	c.mu.Unlock()
}

func (c *FakeUDPConn) putPacket(content []byte) {
	c.mu.RLock()
	if c.closeFlag {
		c.mu.RUnlock()
		pool.PutBuf(content)
		return
	}

	select {
	case c.packets <- content:
	default:
		pool.PutBuf(content)
	}
	c.mu.RUnlock()
}

func (c *FakeUDPConn) Read(b []byte) (n int, err error) {
	if len(b) == 0 {
		if c.IsClosed() {
			return 0, io.EOF
		}
		return 0, nil
	}

	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.unread) > 0 {
		n = copy(b, c.unread)
		c.unread = c.unread[n:]
		if len(c.unread) == 0 {
			c.unread = nil
		}
		c.touch()
		return n, nil
	}

	content, ok := <-c.packets
	if !ok {
		return 0, io.EOF
	}
	c.touch()

	n = copy(b, content)
	if n < len(content) {
		remainder := make([]byte, len(content)-n)
		copy(remainder, content[n:])
		c.unread = remainder
	}
	pool.PutBuf(content)
	return n, nil
}

func (c *FakeUDPConn) Write(b []byte) (n int, err error) {
	if c == nil || c.l == nil {
		return 0, io.ErrClosedPipe
	}
	c.mu.RLock()
	if c.closeFlag {
		c.mu.RUnlock()
		return 0, io.ErrClosedPipe
	}
	c.mu.RUnlock()

	buf := pool.GetBuf(len(b))
	copy(buf, b)

	packet := &UDPPacket{
		Buf:        buf,
		LocalAddr:  c.localAddr,
		RemoteAddr: c.remoteAddr,
	}
	if err := c.l.writeUDPPacket(packet); err != nil {
		pool.PutBuf(buf)
		return 0, err
	}

	c.touch()
	return len(b), nil
}

func (c *FakeUDPConn) Close() error {
	c.mu.Lock()
	if !c.closeFlag {
		c.closeFlag = true
		close(c.packets)
		for pkt := range c.packets {
			pool.PutBuf(pkt)
		}
	}
	c.stopIdleTimer()
	c.mu.Unlock()

	if c.l != nil && c.remoteAddr != nil {
		key := c.remoteAddr.String()
		c.l.mu.Lock()
		if c.l.fakeConns[key] == c {
			delete(c.l.fakeConns, key)
		}
		c.l.mu.Unlock()
	}
	return nil
}

func (c *FakeUDPConn) IsClosed() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.closeFlag
}

func (c *FakeUDPConn) IsAccepted() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.accepted
}

func (c *FakeUDPConn) isNotified() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.notified
}

func (c *FakeUDPConn) setNotified(v bool) {
	c.mu.Lock()
	c.notified = v
	c.mu.Unlock()
}

func (c *FakeUDPConn) markAccepted() {
	c.mu.Lock()
	c.accepted = true
	c.mu.Unlock()
}

func (c *FakeUDPConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *FakeUDPConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *FakeUDPConn) SetDeadline(_ time.Time) error {
	return nil
}

func (c *FakeUDPConn) SetReadDeadline(_ time.Time) error {
	return nil
}

func (c *FakeUDPConn) SetWriteDeadline(_ time.Time) error {
	return nil
}

type UDPListener struct {
	addr        net.Addr
	acceptCh    chan net.Conn
	writeCh     chan *UDPPacket
	closeCh     chan struct{}
	readConn    net.Conn
	closeFlag   bool
	mu          sync.Mutex
	writeMu     sync.RWMutex
	closeChOnce sync.Once
	closeOnce   sync.Once
	wg          sync.WaitGroup

	fakeConns map[string]*FakeUDPConn
}

func (l *UDPListener) signalClose() {
	l.closeChOnce.Do(func() {
		close(l.closeCh)
	})
}

func ListenUDP(bindAddr string, bindPort int) (l *UDPListener, err error) {
	udpAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(bindAddr, strconv.Itoa(bindPort)))
	if err != nil {
		return l, err
	}
	readConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return l, err
	}
	if localUDPAddr, ok := readConn.LocalAddr().(*net.UDPAddr); ok {
		udpAddr = localUDPAddr
	}

	l = &UDPListener{
		addr:      udpAddr,
		acceptCh:  make(chan net.Conn, 1024),
		writeCh:   make(chan *UDPPacket, 1000),
		closeCh:   make(chan struct{}),
		readConn:  readConn,
		fakeConns: make(map[string]*FakeUDPConn),
	}

	// for reading
	l.wg.Go(func() {
		for {
			buf := pool.GetBuf(1450)
			n, remoteAddr, err := readConn.ReadFromUDP(buf)
			if err != nil {
				pool.PutBuf(buf)
				l.signalClose()
				return
			}

			select {
			case <-l.closeCh:
				pool.PutBuf(buf)
				return
			default:
			}

			l.mu.Lock()
			if l.closeFlag {
				l.mu.Unlock()
				pool.PutBuf(buf)
				return
			}
			fakeConn, exist := l.fakeConns[remoteAddr.String()]
			if !exist || fakeConn.IsClosed() {
				fakeConn = NewFakeUDPConn(l, l.Addr(), remoteAddr)
				l.fakeConns[remoteAddr.String()] = fakeConn
			}
			l.mu.Unlock()

			fakeConn.putPacket(buf[:n])

			if !fakeConn.IsAccepted() && !fakeConn.isNotified() {
				select {
				case <-l.closeCh:
					return
				case l.acceptCh <- fakeConn:
					fakeConn.setNotified(true)
				default:
				}
			}
		}
	})

	// for writing
	l.wg.Go(func() {
		for {
			select {
			case <-l.closeCh:
				return
			default:
			}

			select {
			case <-l.closeCh:
				return
			case packet, ok := <-l.writeCh:
				if !ok {
					return
				}

				if addr, ok := packet.RemoteAddr.(*net.UDPAddr); ok {
					if _, err := readConn.WriteToUDP(packet.Buf, addr); err != nil {
						pool.PutBuf(packet.Buf)
						if errors.Is(err, net.ErrClosed) {
							l.signalClose()
							return
						}
						continue
					}
				}
				pool.PutBuf(packet.Buf)
			}
		}
	})

	return
}

func (l *UDPListener) writeUDPPacket(packet *UDPPacket) error {
	if l == nil {
		return fmt.Errorf("udp write nil listener")
	}
	l.writeMu.RLock()
	defer l.writeMu.RUnlock()

	select {
	case <-l.closeCh:
		return fmt.Errorf("udp write closed listener")
	default:
	}

	select {
	case <-l.closeCh:
		return fmt.Errorf("udp write closed listener")
	case l.writeCh <- packet:
		return nil
	}
}

func (l *UDPListener) WriteMsg(buf []byte, remoteAddr *net.UDPAddr) (err error) {
	if l == nil {
		return fmt.Errorf("udp write nil listener")
	}
	// only set remote addr here
	packetBuf := pool.GetBuf(len(buf))
	copy(packetBuf, buf)
	packet := &UDPPacket{
		Buf:        packetBuf,
		RemoteAddr: remoteAddr,
	}
	if err = l.writeUDPPacket(packet); err != nil {
		pool.PutBuf(packetBuf)
	}
	return
}

func (l *UDPListener) Accept() (net.Conn, error) {
	if l == nil {
		return nil, fmt.Errorf("udp listener is nil")
	}
	select {
	case <-l.closeCh:
		return nil, fmt.Errorf("channel for udp listener closed")
	default:
	}

	select {
	case <-l.closeCh:
		return nil, fmt.Errorf("channel for udp listener closed")
	case conn, ok := <-l.acceptCh:
		if !ok {
			return nil, fmt.Errorf("channel for udp listener closed")
		}
		select {
		case <-l.closeCh:
			_ = conn.Close()
			return nil, fmt.Errorf("channel for udp listener closed")
		default:
		}
		if fc, ok := conn.(*FakeUDPConn); ok {
			fc.markAccepted()
		}
		return conn, nil
	}
}

func (l *UDPListener) closeChannels() {
	close(l.acceptCh)
	for conn := range l.acceptCh {
		_ = conn.Close()
	}
	close(l.writeCh)
	for packet := range l.writeCh {
		pool.PutBuf(packet.Buf)
	}
}

func (l *UDPListener) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		l.signalClose()

		l.mu.Lock()
		l.closeFlag = true
		conns := make([]*FakeUDPConn, 0, len(l.fakeConns))
		for _, fc := range l.fakeConns {
			conns = append(conns, fc)
		}
		l.fakeConns = make(map[string]*FakeUDPConn)
		readConn := l.readConn
		l.mu.Unlock()

		for _, fc := range conns {
			_ = fc.Close()
		}
		if readConn != nil {
			_ = readConn.Close()
		}

		l.wg.Wait()

		l.writeMu.Lock()
		l.closeChannels()
		l.writeMu.Unlock()
	})
	return nil
}

func (l *UDPListener) Addr() net.Addr {
	if l == nil {
		return nil
	}
	return l.addr
}

// ConnectedUDPConn is a wrapper for net.UDPConn which converts WriteTo syscalls
// to Write syscalls that are 4 times faster on some OS'es. This should only be
// used for connections that were produced by a net.Dial* call.
type ConnectedUDPConn struct{ *net.UDPConn }

// WriteTo redirects all writes to the Write syscall, which is 4 times faster.
func (c *ConnectedUDPConn) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }
