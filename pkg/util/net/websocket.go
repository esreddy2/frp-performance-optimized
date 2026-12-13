package net

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

var ErrWebsocketListenerClosed = errors.New("websocket listener closed")

const (
	FrpWebsocketPath = "/~!frp"
)

// onceCloseListener shares the underlying close result between Serve and Close.
type onceCloseListener struct {
	net.Listener
	once sync.Once
	err  error
}

func (l *onceCloseListener) Close() error {
	l.once.Do(func() { l.err = l.Listener.Close() })
	return l.err
}

type WebsocketListener struct {
	ln       net.Listener
	acceptCh chan net.Conn
	done     chan struct{}

	server *http.Server

	closeOnce    sync.Once
	teardownOnce sync.Once

	mu       sync.Mutex
	pending  map[net.Conn]func()
	serveErr error
}

// NewWebsocketListener accepts WebSocket connections on ln and takes ownership of it.
func NewWebsocketListener(ln net.Listener) *WebsocketListener {
	wl := newUnstartedWebsocketListener(ln)
	go func() {
		defer wl.closeOnce.Do(func() { close(wl.done) })
		if err := wl.server.Serve(wl.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			wl.mu.Lock()
			wl.serveErr = err
			wl.mu.Unlock()
		}
	}()
	return wl
}

func newUnstartedWebsocketListener(ln net.Listener) *WebsocketListener {
	wl := &WebsocketListener{
		ln:       &onceCloseListener{Listener: ln},
		acceptCh: make(chan net.Conn),
		done:     make(chan struct{}),
		pending:  make(map[net.Conn]func()),
	}

	muxer := http.NewServeMux()
	muxer.Handle(FrpWebsocketPath, websocket.Handler(func(c *websocket.Conn) {
		// The tunnel payload is a raw byte stream (yamux), not UTF-8 text.
		// Send it as binary frames; otherwise RFC 6455-compliant intermediaries
		// (e.g. API gateways/reverse proxies) UTF-8-validate the default text
		// frames and close the connection on invalid bytes.
		c.PayloadType = websocket.BinaryFrame
		notifyCh := make(chan struct{})
		var closeNotifyOnce sync.Once
		closeNotify := func() {
			closeNotifyOnce.Do(func() {
				defer func() { _ = recover() }()
				close(notifyCh)
			})
		}
		conn := WrapCloseNotifyConn(c, func(_ error) {
			defer func() { _ = recover() }()
			closeNotify()
		})
		select {
		case <-wl.done:
			conn.Close()
			return
		default:
		}
		wl.mu.Lock()
		wl.pending[conn] = closeNotify
		wl.mu.Unlock()

		select {
		case <-wl.done:
			wl.mu.Lock()
			delete(wl.pending, conn)
			wl.mu.Unlock()
			closeNotify()
			conn.Close()
			return
		case wl.acceptCh <- conn:
		}

		<-notifyCh
		wl.mu.Lock()
		delete(wl.pending, conn)
		wl.mu.Unlock()
	}))

	wl.server = &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           muxer,
		ReadHeaderTimeout: 60 * time.Second,
	}

	return wl
}

func (p *WebsocketListener) Accept() (net.Conn, error) {
	select {
	case <-p.done:
		p.mu.Lock()
		se := p.serveErr
		p.mu.Unlock()
		if se != nil && !errors.Is(se, http.ErrServerClosed) {
			return nil, fmt.Errorf("%w: %v", ErrWebsocketListenerClosed, se)
		}
		return nil, ErrWebsocketListenerClosed
	case c := <-p.acceptCh:
		p.mu.Lock()
		delete(p.pending, c)
		p.mu.Unlock()
		select {
		case <-p.done:
			c.Close()
			p.mu.Lock()
			se := p.serveErr
			p.mu.Unlock()
			if se != nil && !errors.Is(se, http.ErrServerClosed) {
				return nil, fmt.Errorf("%w: %v", ErrWebsocketListenerClosed, se)
			}
			return nil, ErrWebsocketListenerClosed
		default:
		}
		return c, nil
	}
}

func (p *WebsocketListener) Close() error {
	p.closeOnce.Do(func() { close(p.done) })
	var err error
	p.teardownOnce.Do(func() {
		err = p.server.Close()
		// Serve may not have registered the listener when the server closed.
		if closeErr := p.ln.Close(); err == nil {
			err = closeErr
		}

		p.mu.Lock()
		type pendingItem struct {
			conn  net.Conn
			close func()
		}
		items := make([]pendingItem, 0, len(p.pending))
		for c, closeFn := range p.pending {
			items = append(items, pendingItem{conn: c, close: closeFn})
			delete(p.pending, c)
		}
		se := p.serveErr
		p.mu.Unlock()

		for _, item := range items {
			item.close()
			item.conn.Close()
		}

	drain:
		for {
			select {
			case c := <-p.acceptCh:
				c.Close()
			default:
				break drain
			}
		}

		if err == nil && se != nil && !errors.Is(se, http.ErrServerClosed) {
			err = se
		}
	})
	return err
}

func (p *WebsocketListener) Addr() net.Addr {
	return p.ln.Addr()
}
