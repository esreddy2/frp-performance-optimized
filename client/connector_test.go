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

package client

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	fmux "github.com/fatedier/yamux"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
	netpkg "github.com/fatedier/frp/pkg/util/net"
)

func serveEchoStreams(ctx context.Context, ln net.Listener, tcpMux bool, wg *sync.WaitGroup) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		wg.Go(func() {
			defer c.Close()
			if !tcpMux {
				_, _ = io.Copy(c, c)
				return
			}
			fmuxCfg := fmux.DefaultConfig()
			fmuxCfg.LogOutput = io.Discard
			sess, err := fmux.Server(c, fmuxCfg)
			if err != nil {
				return
			}
			defer sess.Close()
			go func() {
				<-ctx.Done()
				_ = sess.Close()
			}()
			for {
				stream, err := sess.AcceptStream()
				if err != nil {
					return
				}
				wg.Go(func() {
					defer stream.Close()
					_, _ = io.Copy(stream, stream)
				})
			}
		})
	}
}

func TestConnectorTCPMuxLifecycle(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	})
	wg.Go(func() {
		serveEchoStreams(ctx, ln, true, &wg)
	})

	cfg := &v1.ClientCommonConfig{
		ServerAddr: "127.0.0.1",
		ServerPort: ln.Addr().(*net.TCPAddr).Port,
	}
	cfg.Transport.Protocol = "tcp"
	require.NoError(t, cfg.Complete())
	cfg.Transport.TCPMux = new(true)
	cfg.Transport.TLS.Enable = new(false)

	connector := NewConnector(ctx, cfg)
	require.NoError(t, connector.Open())

	// Open two streams on the shared yamux session.
	for _, payload := range []string{"stream-1", "stream-2"} {
		stream, err := connector.Connect()
		require.NoError(t, err)
		_, err = stream.Write([]byte(payload))
		require.NoError(t, err)
		buf := make([]byte, len(payload))
		_, err = io.ReadFull(stream, buf)
		require.NoError(t, err)
		require.Equal(t, payload, string(buf))
		require.NoError(t, stream.Close())
	}

	// Re-open replaces the existing mux session cleanly.
	require.NoError(t, connector.Open())
	stream, err := connector.Connect()
	require.NoError(t, err)
	require.NoError(t, stream.Close())

	require.NoError(t, connector.Close())

	// MessageConnector wraps Connect/Close and exchanges messages over muxed stream.
	mc := newMessageConnector(NewConnector(ctx, cfg), wire.ProtocolV1)
	require.NoError(t, mc.connector.Open())
	msgConn, err := mc.Connect()
	require.NoError(t, err)
	require.NoError(t, msgConn.WriteMsg(&msg.Ping{Timestamp: 42}))
	var pong msg.Ping
	require.NoError(t, msgConn.ReadMsgInto(&pong))
	require.Equal(t, int64(42), pong.Timestamp)
	require.NoError(t, mc.Close())

	// TCPMux=true Open() failure returns dial error cleanly.
	badCfg := &v1.ClientCommonConfig{
		ServerAddr: "127.0.0.1",
		ServerPort: 1,
	}
	badCfg.Transport.Protocol = "tcp"
	require.NoError(t, badCfg.Complete())
	badCfg.Transport.TCPMux = new(true)
	badCfg.Transport.TLS.Enable = new(false)
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	badConn := NewConnector(canceledCtx, badCfg)
	require.Error(t, badConn.Open())
	require.NoError(t, badConn.Close())
}

func TestConnectorWebsocketAndWSS(t *testing.T) {
	t.Run("websocket without TLS", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		wsLn := netpkg.NewWebsocketListener(rawLn)

		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		t.Cleanup(func() {
			cancel()
			_ = wsLn.Close()
			wg.Wait()
		})
		wg.Go(func() {
			serveEchoStreams(ctx, wsLn, false, &wg)
		})

		cfg := &v1.ClientCommonConfig{
			ServerAddr: "127.0.0.1",
			ServerPort: rawLn.Addr().(*net.TCPAddr).Port,
		}
		cfg.Transport.Protocol = "websocket"
		require.NoError(t, cfg.Complete())
		cfg.Transport.TCPMux = new(false)
		cfg.Transport.TLS.Enable = new(false)

		connector := NewConnector(ctx, cfg)
		defer connector.Close()
		require.NoError(t, connector.Open())

		conn, err := connector.Connect()
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))

		payload := []byte("ws-echo-payload")
		_, err = conn.Write(payload)
		require.NoError(t, err)
		got := make([]byte, len(payload))
		_, err = io.ReadFull(conn, got)
		require.NoError(t, err)
		require.Equal(t, payload, got)
	})

	t.Run("wss with implicit TLS and custom CA", func(t *testing.T) {
		certPEM, keyPEM := generateSelfSignedCert(t, "wss.example.com")
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		require.NoError(t, err)

		caFile := filepath.Join(t.TempDir(), "ca.pem")
		require.NoError(t, os.WriteFile(caFile, certPEM, 0o600))

		tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		})
		require.NoError(t, err)
		wsLn := netpkg.NewWebsocketListener(tlsLn)

		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		t.Cleanup(func() {
			cancel()
			_ = wsLn.Close()
			wg.Wait()
		})
		wg.Go(func() {
			serveEchoStreams(ctx, wsLn, true, &wg)
		})

		cfg := &v1.ClientCommonConfig{
			ServerAddr: "127.0.0.1",
			ServerPort: tlsLn.Addr().(*net.TCPAddr).Port,
		}
		cfg.Transport.Protocol = "wss"
		require.NoError(t, cfg.Complete())
		cfg.Transport.TCPMux = new(true)
		cfg.Transport.TLS.Enable = new(false) // wss uses implicit TLS even when Enable=false
		cfg.Transport.TLS.TrustedCaFile = caFile
		cfg.Transport.TLS.ServerName = "wss.example.com"

		connector := NewConnector(ctx, cfg)
		defer connector.Close()
		require.NoError(t, connector.Open())

		conn, err := connector.Connect()
		require.NoError(t, err)
		defer conn.Close()

		payload := []byte("wss-mux-payload")
		_, err = conn.Write(payload)
		require.NoError(t, err)
		got := make([]byte, len(payload))
		_, err = io.ReadFull(conn, got)
		require.NoError(t, err)
		require.Equal(t, payload, got)
	})
}
