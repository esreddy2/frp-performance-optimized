// Copyright 2026 The frp Authors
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
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/websocket"
)

type closeStubListener struct {
	closed    chan struct{}
	closes    atomic.Int32
	err       error
	acceptErr error
}

func (l *closeStubListener) Accept() (net.Conn, error) {
	if l.acceptErr != nil {
		return nil, l.acceptErr
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *closeStubListener) Close() error {
	if l.closes.Add(1) > 1 {
		return net.ErrClosed
	}
	close(l.closed)
	return l.err
}

func (l *closeStubListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

func TestWebsocketListenerAcceptUnblocksOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wl := NewWebsocketListener(&closeStubListener{closed: make(chan struct{})})
		t.Cleanup(func() { wl.Close() })
		errCh := make(chan error, 3)
		for range 3 {
			go func() {
				c, err := wl.Accept()
				if c != nil {
					t.Error("Accept returned a connection without a sender")
				}
				errCh <- err
			}()
		}
		synctest.Wait() // All Accept calls are blocked before Close.
		require.Empty(t, errCh)

		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() {
				if err := wl.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
			})
		}
		wg.Wait()
		synctest.Wait()
		require.Len(t, errCh, 3)
		for range 3 {
			require.ErrorIs(t, <-errCh, ErrWebsocketListenerClosed)
		}
		c, err := wl.Accept()
		require.Nil(t, c)
		require.ErrorIs(t, err, ErrWebsocketListenerClosed)
	})
}

func TestWebsocketListenerCloseError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		closeErr := errors.New("listener close failed")
		ln := &closeStubListener{closed: make(chan struct{}), err: closeErr}
		wl := NewWebsocketListener(ln)
		synctest.Wait() // Let Serve register its listener before Close.
		require.ErrorIs(t, wl.Close(), closeErr)
		require.NoError(t, wl.Close())
		synctest.Wait()
		require.EqualValues(t, 1, ln.closes.Load())
	})
}

func TestWebsocketListenerCloseBeforeServe(t *testing.T) {
	closeErr := errors.New("listener close failed")
	ln := &closeStubListener{closed: make(chan struct{}), err: closeErr}
	wl := newUnstartedWebsocketListener(ln)

	require.ErrorIs(t, wl.Close(), closeErr)
	require.EqualValues(t, 1, ln.closes.Load())
	// Starting Serve here guarantees Close finished before listener registration.
	require.ErrorIs(t, wl.server.Serve(wl.ln), http.ErrServerClosed)
	require.NoError(t, wl.Close())
	require.EqualValues(t, 1, ln.closes.Load())
}

func TestWebsocketListenerCloseAfterServeError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		closeErr := errors.New("listener close failed")
		ln := &closeStubListener{closed: make(chan struct{}), acceptErr: net.ErrClosed, err: closeErr}
		wl := NewWebsocketListener(ln)
		synctest.Wait() // Serve has returned from Accept and closed the listener.
		require.EqualValues(t, 1, ln.closes.Load())
		require.ErrorIs(t, wl.Close(), closeErr)
		require.NoError(t, wl.Close())
		require.EqualValues(t, 1, ln.closes.Load())
	})
}

func TestWebsocketListenerCloseReleasesTCPPort(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	wl := newUnstartedWebsocketListener(ln)
	require.NoError(t, wl.Close())

	rebound, err := net.Listen("tcp4", wl.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = rebound.Close() })
	require.ErrorIs(t, wl.server.Serve(wl.ln), http.ErrServerClosed)
	require.NoError(t, wl.Close())
}

type websocketPipeHijacker struct {
	*httptest.ResponseRecorder
	conn net.Conn
	rw   *bufio.ReadWriter
}

func (h *websocketPipeHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.conn, h.rw, nil
}

func newWebsocketPipe(t *testing.T) (*WebsocketListener, *websocket.Conn, net.Conn, <-chan struct{}) {
	t.Helper()
	wl := NewWebsocketListener(&closeStubListener{closed: make(chan struct{})})
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		wl.Close()
		serverConn.Close()
		clientConn.Close()
	})
	require.NoError(t, serverConn.SetDeadline(time.Now().Add(time.Second)))
	require.NoError(t, clientConn.SetDeadline(time.Now().Add(time.Second)))
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		rw := bufio.NewReadWriter(bufio.NewReader(serverConn), bufio.NewWriter(serverConn))
		req, err := http.ReadRequest(rw.Reader)
		if err != nil {
			t.Errorf("ReadRequest: %v", err)
			return
		}
		wl.server.Handler.ServeHTTP(&websocketPipeHijacker{httptest.NewRecorder(), serverConn, rw}, req)
	}()
	cfg, err := websocket.NewConfig("ws://localhost"+FrpWebsocketPath, "http://localhost")
	require.NoError(t, err)
	peer, err := websocket.NewClient(cfg, clientConn)
	require.NoError(t, err)
	return wl, peer, serverConn, handlerDone
}

func TestWebsocketListenerUnacceptedConnectionClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wl, peer, raw, handlerDone := newWebsocketPipe(t)
		peerErr := make(chan error, 1)
		go func() {
			_, err := peer.Read(make([]byte, 1))
			peerErr <- err
		}()
		// No Accept consumer exists. Do not Wait here: it would synchronize
		// the handler's send with Close and hide the baseline send/close race.
		require.NoError(t, wl.Close())
		require.ErrorIs(t, <-peerErr, io.EOF)
		<-handlerDone
		_, err := raw.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.ErrClosedPipe)
	})
}

func TestWebsocketListenerAcceptedConnectionOwnership(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wl, peer, raw, handlerDone := newWebsocketPipe(t)
		owner, err := wl.Accept()
		require.NoError(t, err)
		t.Cleanup(func() {
			raw.Close()
			owner.Close()
		})
		require.NoError(t, wl.Close())

		payload := []byte{0, 255, 128, 42}
		reply := []byte("reply")
		gotReply := make([]byte, len(reply))
		peerErr := make(chan error, 2)
		go func() {
			if _, err := peer.Write(payload); err != nil {
				peerErr <- err
				return
			}
			_, err := io.ReadFull(peer, gotReply)
			peerErr <- err
			_, err = peer.Read(make([]byte, 1))
			peerErr <- err
		}()
		got := make([]byte, len(payload))
		_, err = io.ReadFull(owner, got)
		require.NoError(t, err)
		require.Equal(t, payload, got)
		_, err = owner.Write(reply)
		require.NoError(t, err)
		require.NoError(t, <-peerErr)
		require.Equal(t, reply, gotReply)
		require.NoError(t, owner.Close())
		require.NoError(t, owner.Close())
		require.ErrorIs(t, <-peerErr, io.EOF)
		<-handlerDone
		_, err = raw.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.ErrClosedPipe)
	})
}

type failListener struct{}

func (l *failListener) Accept() (net.Conn, error) {
	return nil, errors.New("listener hardware failure")
}

func (l *failListener) Close() error {
	return nil
}

func (l *failListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}
}

func TestWebsocketListenerAcceptUnblocksOnServeError(t *testing.T) {
	ln := &failListener{}
	wl := NewWebsocketListener(ln)
	defer wl.Close()

	errCh := make(chan error, 1)
	go func() {
		_, err := wl.Accept()
		errCh <- err
	}()

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, ErrWebsocketListenerClosed)
		require.Contains(t, err.Error(), "listener hardware failure")
	case <-time.After(2 * time.Second):
		t.Fatal("Accept() deadlocked when Serve(ln) exited with an error")
	}
}

type frameCaptureConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *frameCaptureConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	_, _ = c.buf.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *frameCaptureConn) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

type gatedStubListener struct {
	acceptGate chan struct{}
	closed     chan struct{}
	closes     atomic.Int32
	acceptErr  error
	err        error
}

func (l *gatedStubListener) Accept() (net.Conn, error) {
	<-l.acceptGate
	return nil, l.acceptErr
}

func (l *gatedStubListener) Close() error {
	if l.closes.Add(1) > 1 {
		return net.ErrClosed
	}
	close(l.closed)
	return l.err
}

func (l *gatedStubListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

func TestWebsocketListenerBinaryFrameAndPendingCleanup(t *testing.T) {
	t.Run("accepted connection uses binary frames", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ln := &closeStubListener{closed: make(chan struct{})}
			wl := NewWebsocketListener(ln)
			serverConn, clientConn := net.Pipe()
			captureConn := &frameCaptureConn{Conn: serverConn}
			t.Cleanup(func() {
				wl.Close()
				serverConn.Close()
				clientConn.Close()
			})
			require.NoError(t, serverConn.SetDeadline(time.Now().Add(time.Second)))
			require.NoError(t, clientConn.SetDeadline(time.Now().Add(time.Second)))

			handlerDone := make(chan struct{})
			go func() {
				defer close(handlerDone)
				rw := bufio.NewReadWriter(bufio.NewReader(captureConn), bufio.NewWriter(captureConn))
				req, err := http.ReadRequest(rw.Reader)
				if err != nil {
					t.Errorf("ReadRequest: %v", err)
					return
				}
				wl.server.Handler.ServeHTTP(&websocketPipeHijacker{httptest.NewRecorder(), captureConn, rw}, req)
			}()

			cfg, err := websocket.NewConfig("ws://localhost"+FrpWebsocketPath, "http://localhost")
			require.NoError(t, err)
			peer, err := websocket.NewClient(cfg, clientConn)
			require.NoError(t, err)

			owner, err := wl.Accept()
			require.NoError(t, err)
			t.Cleanup(func() {
				_ = owner.Close()
			})

			payload := []byte{0x00, 0xff, 0xfe, 0x80}
			got := make([]byte, len(payload))
			readErr := make(chan error, 2)
			go func() {
				_, rErr := io.ReadFull(peer, got)
				readErr <- rErr
				_, rErr = peer.Read(make([]byte, 1))
				readErr <- rErr
			}()

			require.NoError(t, wl.Close())
			require.EqualValues(t, 1, ln.closes.Load())

			n, err := owner.Write(payload)
			require.NoError(t, err)
			require.Equal(t, len(payload), n)
			require.NoError(t, <-readErr)
			require.Equal(t, payload, got)

			rawWritten := captureConn.Bytes()
			sep := bytes.Index(rawWritten, []byte("\r\n\r\n"))
			require.NotEqual(t, -1, sep, "expected HTTP 101 handshake response")
			frame := rawWritten[sep+4:]
			require.NotEmpty(t, frame)
			require.Equal(t, byte(websocket.BinaryFrame), frame[0]&0x0f)

			require.NoError(t, owner.Close())
			require.ErrorIs(t, <-readErr, io.EOF)
			<-handlerDone
		})
	})

	t.Run("pending cleanup when Close runs after Serve error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			acceptErr := errors.New("accept hardware failure")
			ln := &gatedStubListener{
				acceptGate: make(chan struct{}),
				closed:     make(chan struct{}),
				acceptErr:  acceptErr,
			}
			wl := NewWebsocketListener(ln)
			serverConn, clientConn := net.Pipe()
			t.Cleanup(func() {
				wl.Close()
				serverConn.Close()
				clientConn.Close()
			})
			require.NoError(t, serverConn.SetDeadline(time.Now().Add(time.Second)))
			require.NoError(t, clientConn.SetDeadline(time.Now().Add(time.Second)))

			handlerDone := make(chan struct{})
			go func() {
				defer close(handlerDone)
				rw := bufio.NewReadWriter(bufio.NewReader(serverConn), bufio.NewWriter(serverConn))
				req, err := http.ReadRequest(rw.Reader)
				if err != nil {
					t.Errorf("ReadRequest: %v", err)
					return
				}
				wl.server.Handler.ServeHTTP(&websocketPipeHijacker{httptest.NewRecorder(), serverConn, rw}, req)
			}()

			cfg, err := websocket.NewConfig("ws://localhost"+FrpWebsocketPath, "http://localhost")
			require.NoError(t, err)
			peer, err := websocket.NewClient(cfg, clientConn)
			require.NoError(t, err)

			peerErr := make(chan error, 1)
			go func() {
				_, pErr := peer.Read(make([]byte, 1))
				peerErr <- pErr
			}()

			synctest.Wait()
			wl.mu.Lock()
			pendingCount := len(wl.pending)
			wl.mu.Unlock()
			require.Equal(t, 1, pendingCount)

			close(ln.acceptGate)
			synctest.Wait()

			<-handlerDone
			require.ErrorIs(t, <-peerErr, io.EOF)
			_, err = serverConn.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.ErrClosedPipe)
			require.EqualValues(t, 1, ln.closes.Load())

			wl.mu.Lock()
			pendingCount = len(wl.pending)
			wl.mu.Unlock()
			require.Equal(t, 0, pendingCount)

			require.ErrorIs(t, wl.Close(), acceptErr)
			require.NoError(t, wl.Close())
			require.EqualValues(t, 1, ln.closes.Load())
		})
	})

	t.Run("pending cleanup when Close runs concurrently with unaccepted handshake", func(t *testing.T) {
		for range 5 {
			synctest.Test(t, func(t *testing.T) {
				ln := &closeStubListener{closed: make(chan struct{})}
				wl := NewWebsocketListener(ln)
				serverConn, clientConn := net.Pipe()
				t.Cleanup(func() {
					wl.Close()
					serverConn.Close()
					clientConn.Close()
				})
				require.NoError(t, serverConn.SetDeadline(time.Now().Add(time.Second)))
				require.NoError(t, clientConn.SetDeadline(time.Now().Add(time.Second)))

				handlerDone := make(chan struct{})
				go func() {
					defer close(handlerDone)
					rw := bufio.NewReadWriter(bufio.NewReader(serverConn), bufio.NewWriter(serverConn))
					req, err := http.ReadRequest(rw.Reader)
					if err != nil {
						t.Errorf("ReadRequest: %v", err)
						return
					}
					wl.server.Handler.ServeHTTP(&websocketPipeHijacker{httptest.NewRecorder(), serverConn, rw}, req)
				}()

				cfg, err := websocket.NewConfig("ws://localhost"+FrpWebsocketPath, "http://localhost")
				require.NoError(t, err)
				peer, err := websocket.NewClient(cfg, clientConn)
				require.NoError(t, err)

				peerErr := make(chan error, 1)
				go func() {
					_, pErr := peer.Read(make([]byte, 1))
					peerErr <- pErr
				}()

				require.NoError(t, wl.Close())
				require.ErrorIs(t, <-peerErr, io.EOF)
				<-handlerDone
				_, err = serverConn.Read(make([]byte, 1))
				require.ErrorIs(t, err, io.ErrClosedPipe)

				wl.mu.Lock()
				pendingCount := len(wl.pending)
				wl.mu.Unlock()
				require.Equal(t, 0, pendingCount)
				require.EqualValues(t, 1, ln.closes.Load())
				require.NoError(t, wl.Close())
			})
		}
	})

	t.Run("Close tears down live pending HTTP 101 upgrade before Accept", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			wl, peer, raw, handlerDone := newWebsocketPipe(t)
			peerErr := make(chan error, 1)
			go func() {
				_, pErr := peer.Read(make([]byte, 1))
				peerErr <- pErr
			}()

			// Wait until the handler goroutine is durably blocked on wl.acceptCh <- conn
			// with the connection registered in wl.pending.
			synctest.Wait()
			wl.mu.Lock()
			pendingCount := len(wl.pending)
			wl.mu.Unlock()
			require.Equal(t, 1, pendingCount)

			require.NoError(t, wl.Close())
			require.ErrorIs(t, <-peerErr, io.EOF)
			<-handlerDone

			_, err := raw.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.ErrClosedPipe)

			wl.mu.Lock()
			pendingCount = len(wl.pending)
			wl.mu.Unlock()
			require.Equal(t, 0, pendingCount)
		})
	})

	t.Run("Accept post-dequeue done recheck and Close acceptCh drain", func(t *testing.T) {
		ln := &closeStubListener{closed: make(chan struct{})}
		wl := newUnstartedWebsocketListener(ln)
		wl.acceptCh = make(chan net.Conn, 2)

		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		// Simulate a connection queued in acceptCh and closed simultaneously with serveErr.
		wl.mu.Lock()
		wl.serveErr = errors.New("serve boom")
		wl.mu.Unlock()
		wl.acceptCh <- c1
		wl.closeOnce.Do(func() { close(wl.done) })

		// Drain via Accept() when both <-p.done and <-p.acceptCh are ready (run loop to hit inner <-p.done).
		for range 20 {
			c3, c4 := net.Pipe()
			wl2 := newUnstartedWebsocketListener(&closeStubListener{closed: make(chan struct{})})
			wl2.acceptCh = make(chan net.Conn, 1)
			wl2.mu.Lock()
			wl2.serveErr = errors.New("serve boom")
			wl2.mu.Unlock()
			wl2.acceptCh <- c3
			wl2.closeOnce.Do(func() { close(wl2.done) })

			got, err := wl2.Accept()
			require.Nil(t, got)
			require.ErrorIs(t, err, ErrWebsocketListenerClosed)
			require.Contains(t, err.Error(), "serve boom")
			_ = c3.Close()
			_ = c4.Close()
		}

		// Ensure Close() drains any remaining conn in acceptCh and closes it.
		require.ErrorContains(t, wl.Close(), "serve boom")
		_, err := c2.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
	})
}
