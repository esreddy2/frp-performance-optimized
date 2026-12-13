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
	"net"
	"sync"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

var ErrKCPListenerClosed = errors.New("kcp listener closed")

type KCPListener struct {
	listener net.Listener
	acceptCh chan net.Conn
	done     chan struct{}

	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

func ListenKcp(address string) (l *KCPListener, err error) {
	listener, err := kcp.ListenWithOptions(address, nil, 10, 3)
	if err != nil {
		return l, err
	}
	if err := listener.SetReadBuffer(4194304); err != nil {
		listener.Close()
		return nil, err
	}
	if err := listener.SetWriteBuffer(4194304); err != nil {
		listener.Close()
		return nil, err
	}

	l = &KCPListener{
		listener: listener,
		acceptCh: make(chan net.Conn, 128),
		done:     make(chan struct{}),
	}

	l.wg.Go(func() {
		l.runAcceptLoop(listener.AcceptKCP)
	})
	return l, err
}

func (l *KCPListener) runAcceptLoop(accept func() (*kcp.UDPSession, error)) {
	var tempDelay time.Duration
	for {
		conn, err := accept()
		if err != nil {
			select {
			case <-l.done:
				return
			default:
			}
			if tempDelay == 0 {
				tempDelay = 5 * time.Millisecond
			} else {
				tempDelay *= 2
			}
			if maxDelay := time.Second; tempDelay > maxDelay {
				tempDelay = maxDelay
			}
			timer := time.NewTimer(tempDelay)
			select {
			case <-l.done:
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		tempDelay = 0
		conn.SetStreamMode(true)
		conn.SetWriteDelay(true)
		conn.SetNoDelay(1, 20, 2, 1)
		conn.SetMtu(1350)
		conn.SetWindowSize(1024, 1024)
		conn.SetACKNoDelay(false)

		handoff := func() bool {
			defer func() { _ = recover() }()
			select {
			case <-l.done:
				return false
			case l.acceptCh <- conn:
				return true
			}
		}
		if !handoff() {
			conn.Close()
		}
	}
}

func (l *KCPListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, ErrKCPListenerClosed
	default:
	}
	select {
	case <-l.done:
		return nil, ErrKCPListenerClosed
	case conn, ok := <-l.acceptCh:
		if !ok {
			return nil, ErrKCPListenerClosed
		}
		select {
		case <-l.done:
			_ = conn.Close()
			return nil, ErrKCPListenerClosed
		default:
		}
		return conn, nil
	}
}

func (l *KCPListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.done)
		if l.listener != nil {
			l.closeErr = l.listener.Close()
		}
		l.wg.Wait()
		// Drain any connections already buffered but not yet accepted so
		// they are torn down instead of leaking until their deadline.
		for {
			select {
			case conn := <-l.acceptCh:
				_ = conn.Close()
			default:
				return
			}
		}
	})
	return l.closeErr
}

func (l *KCPListener) Addr() net.Addr {
	return l.listener.Addr()
}

func NewKCPConnFromUDP(conn *net.UDPConn, connected bool, raddr string) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("udp conn is nil")
	}
	if raddr == "" {
		return nil, errors.New("invalid remote udp address")
	}
	udpAddr, err := net.ResolveUDPAddr("udp", raddr)
	if err != nil {
		return nil, err
	}
	if udpAddr == nil || udpAddr.IP == nil || udpAddr.Port == 0 {
		return nil, errors.New("invalid remote udp address")
	}
	var pConn net.PacketConn = conn
	if connected {
		pConn = &ConnectedUDPConn{conn}
	}
	kcpConn, err := kcp.NewConn4(1, udpAddr, nil, 10, 3, false, pConn)
	if err != nil {
		return nil, err
	}
	kcpConn.SetStreamMode(true)
	kcpConn.SetWriteDelay(true)
	kcpConn.SetNoDelay(1, 20, 2, 1)
	kcpConn.SetMtu(1350)
	kcpConn.SetWindowSize(1024, 1024)
	kcpConn.SetACKNoDelay(false)
	return kcpConn, nil
}
