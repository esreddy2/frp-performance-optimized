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

//go:build !frps

package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	fmux "github.com/fatedier/yamux"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
	"github.com/fatedier/frp/pkg/transport"
	netpkg "github.com/fatedier/frp/pkg/util/net"
	"github.com/fatedier/frp/pkg/util/xlog"
)

func TestReadNatHoleSidUsesSelectedWireProtocol(t *testing.T) {
	for _, tc := range []struct {
		name         string
		wireProtocol string
	}{
		{name: "v2", wireProtocol: wire.ProtocolV2},
		{name: "v1", wireProtocol: wire.ProtocolV1},
		{name: "default", wireProtocol: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			setPipeDeadline(t, client, server)

			errCh := make(chan error, 1)
			go func() {
				writerRW, err := msg.NewReadWriter(server, tc.wireProtocol)
				if err != nil {
					errCh <- err
					return
				}
				writer := msg.NewConn(server, writerRW)
				errCh <- writer.WriteMsg(&msg.NatHoleSid{Sid: "sid"})
			}()

			out, err := readNatHoleSid(client, tc.wireProtocol)
			require.NoError(t, err)
			require.Equal(t, "sid", out.Sid)
			require.NoError(t, <-errCh)
		})
	}
}

func setPipeDeadline(t *testing.T, conns ...net.Conn) {
	t.Helper()

	deadline := time.Now().Add(time.Second)
	for _, conn := range conns {
		require.NoError(t, conn.SetDeadline(deadline))
	}
}

func TestXTCPProxyConstructorAndInWorkConnError(t *testing.T) {
	base := &BaseProxy{
		baseCfg: &v1.ProxyBaseConfig{Name: "xtcp-test"},
		clientCfg: &v1.ClientCommonConfig{
			Transport: v1.ClientTransportConfig{WireProtocol: wire.ProtocolV1},
		},
		xl:  xlog.New(),
		ctx: context.Background(),
	}

	require.Nil(t, NewXTCPProxy(base, &v1.TCPProxyConfig{}))

	xtcpCfg := &v1.XTCPProxyConfig{
		ProxyBaseConfig: v1.ProxyBaseConfig{Name: "xtcp-test", Type: "xtcp"},
	}
	pxy := NewXTCPProxy(base, xtcpCfg)
	require.NotNil(t, pxy)

	// InWorkConn when peer closes immediately returns cleanly after readNatHoleSid error
	c1, c2 := net.Pipe()
	_ = c2.Close()
	pxy.InWorkConn(c1, &msg.StartWorkConn{})
}

func TestXTCPProxyListenByQUICConcurrentNoRace(t *testing.T) {
	clientCfg := &v1.ClientCommonConfig{}
	require.NoError(t, clientCfg.Complete())

	const workers = 4
	start := make(chan struct{})
	cancels := make([]context.CancelFunc, 0, workers)
	var wg sync.WaitGroup

	for range workers {
		ctx, cancel := context.WithCancel(context.Background())
		cancels = append(cancels, cancel)
		base := &BaseProxy{
			baseCfg:   &v1.ProxyBaseConfig{Name: "xtcp-quic-race"},
			clientCfg: clientCfg,
			xl:        xlog.New(),
			ctx:       ctx,
		}
		pxy := &XTCPProxy{
			BaseProxy: base,
			cfg:       &v1.XTCPProxyConfig{ProxyBaseConfig: v1.ProxyBaseConfig{Name: "xtcp-quic-race", Type: "xtcp"}},
		}

		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		t.Cleanup(func() { _ = udpConn.Close() })
		raddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 65500}

		wg.Go(func() {
			<-start
			pxy.listenByQUIC(udpConn, raddr, &msg.StartWorkConn{})
		})
	}

	close(start)
	// Allow concurrent listenByQUIC calls to initialize and enter quicListener.Accept.
	time.Sleep(50 * time.Millisecond)

	for _, cancel := range cancels {
		cancel()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent listenByQUIC did not exit in time")
	}
}

func startLocalTCPEcho(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestXTCPProxyListenByKCP(t *testing.T) {
	t.Run("success echoes stream and ownConn=false closes udp socket", func(t *testing.T) {
		localPort := startLocalTCPEcho(t)
		clientCfg := &v1.ClientCommonConfig{}
		require.NoError(t, clientCfg.Complete())

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		base := &BaseProxy{
			baseCfg: &v1.ProxyBaseConfig{
				Name:         "xtcp-kcp",
				ProxyBackend: v1.ProxyBackend{LocalIP: "127.0.0.1", LocalPort: localPort},
			},
			clientCfg: clientCfg,
			xl:        xlog.New(),
			ctx:       ctx,
		}
		pxy := &XTCPProxy{
			BaseProxy: base,
			cfg:       &v1.XTCPProxyConfig{ProxyBaseConfig: *base.baseCfg},
		}

		listenConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		proxyAddr := listenConn.LocalAddr().(*net.UDPAddr)

		peerConn, err := net.DialUDP("udp", nil, proxyAddr)
		require.NoError(t, err)
		defer peerConn.Close()
		peerAddr := peerConn.LocalAddr().(*net.UDPAddr)

		done := make(chan struct{})
		go func() {
			defer close(done)
			pxy.listenByKCP(listenConn, peerAddr, &msg.StartWorkConn{})
		}()

		kcpClient, err := netpkg.NewKCPConnFromUDP(peerConn, true, proxyAddr.String())
		require.NoError(t, err)
		defer kcpClient.Close()

		fmuxCfg := fmux.DefaultConfig()
		fmuxCfg.LogOutput = io.Discard
		sess, err := fmux.Client(kcpClient, fmuxCfg)
		require.NoError(t, err)

		stream, err := sess.OpenStream()
		require.NoError(t, err)
		require.NoError(t, stream.SetDeadline(time.Now().Add(3*time.Second)))

		payload := []byte("xtcp-kcp-echo")
		_, err = stream.Write(payload)
		require.NoError(t, err)
		got := make([]byte, len(payload))
		_, err = io.ReadFull(stream, got)
		require.NoError(t, err)
		require.Equal(t, payload, got)
		_ = stream.Close()

		// Cancel pxy.ctx to tear down listenByKCP; lConn.Close() must release
		// proxyAddr despite ownConn=false.
		require.NoError(t, sess.Close())
		cancel()

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("listenByKCP did not exit after context cancel")
		}

		rebound, err := net.ListenUDP("udp", proxyAddr)
		require.NoError(t, err, "listenByKCP did not close lConn")
		require.NoError(t, rebound.Close())
	})

	t.Run("fmux.Server error closes remote and lConn", func(t *testing.T) {
		origServer := newYamuxServer
		var capturedRemote net.Conn
		newYamuxServer = func(conn io.ReadWriteCloser, cfg *fmux.Config) (*fmux.Session, error) {
			capturedRemote = conn.(net.Conn)
			return nil, errors.New("forced yamux server error")
		}
		t.Cleanup(func() {
			newYamuxServer = origServer
		})

		clientCfg := &v1.ClientCommonConfig{}
		require.NoError(t, clientCfg.Complete())
		pxy := &XTCPProxy{
			BaseProxy: &BaseProxy{
				baseCfg:   &v1.ProxyBaseConfig{Name: "xtcp-kcp-err"},
				clientCfg: clientCfg,
				xl:        xlog.New(),
				ctx:       context.Background(),
			},
			cfg: &v1.XTCPProxyConfig{ProxyBaseConfig: v1.ProxyBaseConfig{Name: "xtcp-kcp-err"}},
		}

		listenConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		proxyAddr := listenConn.LocalAddr().(*net.UDPAddr)
		raddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 65432}

		pxy.listenByKCP(listenConn, raddr, &msg.StartWorkConn{})

		require.NotNil(t, capturedRemote)
		_, writeErr := capturedRemote.Write([]byte("after-close"))
		require.Error(t, writeErr, "remote KCP conn was not closed when fmux.Server failed")

		rebound, err := net.ListenUDP("udp", proxyAddr)
		require.NoError(t, err, "listenByKCP leaked UDP socket on fmux.Server error")
		require.NoError(t, rebound.Close())
	})
}

func TestXTCPProxyListenByQUICClosesListenConnAndAcceptsStreams(t *testing.T) {
	localPort := startLocalTCPEcho(t)
	clientCfg := &v1.ClientCommonConfig{}
	require.NoError(t, clientCfg.Complete())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	base := &BaseProxy{
		baseCfg: &v1.ProxyBaseConfig{
			Name:         "xtcp-quic-streams",
			ProxyBackend: v1.ProxyBackend{LocalIP: "127.0.0.1", LocalPort: localPort},
		},
		clientCfg: clientCfg,
		xl:        xlog.New(),
		ctx:       ctx,
	}
	pxy := &XTCPProxy{
		BaseProxy: base,
		cfg:       &v1.XTCPProxyConfig{ProxyBaseConfig: *base.baseCfg},
	}

	listenConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	proxyAddr := listenConn.LocalAddr().(*net.UDPAddr)

	allowedUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer allowedUDP.Close()
	raddr := allowedUDP.LocalAddr().(*net.UDPAddr)

	rogueUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer rogueUDP.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		pxy.listenByQUIC(listenConn, raddr, &msg.StartWorkConn{})
	}()

	clientTLS, err := transport.NewClientTLSConfigWithSystemCA("", "", "", "", false)
	require.NoError(t, err)
	clientTLS.NextProtos = []string{"frp"}

	// Wait for quicListener to start by dialing from the allowed peer socket.
	var allowedConn *quic.Conn
	require.Eventually(t, func() bool {
		dialCtx, dialCancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer dialCancel()
		c, dialErr := quic.Dial(dialCtx, allowedUDP, proxyAddr, clientTLS, nil)
		if dialErr != nil {
			return false
		}
		allowedConn = c
		return true
	}, 3*time.Second, 20*time.Millisecond)
	defer allowedConn.CloseWithError(0, "")

	// A peer from a different remote address must be rejected/closed immediately.
	rogueCtx, rogueCancel := context.WithTimeout(ctx, 2*time.Second)
	defer rogueCancel()
	rogueConn, err := quic.Dial(rogueCtx, rogueUDP, proxyAddr, clientTLS, nil)
	if err == nil {
		select {
		case <-rogueConn.Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("rogue QUIC peer was not closed by listenByQUIC")
		}
		_ = rogueConn.CloseWithError(0, "")
	}

	// Allowed peer opens a stream and echoes through HandleTCPWorkConnection.
	stream, err := allowedConn.OpenStreamSync(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.SetDeadline(time.Now().Add(3*time.Second)))

	payload := []byte("xtcp-quic-echo")
	_, err = stream.Write(payload)
	require.NoError(t, err)
	got := make([]byte, len(payload))
	_, err = io.ReadFull(stream, got)
	require.NoError(t, err)
	require.Equal(t, payload, got)
	_ = stream.Close()

	// Cancel proxy context; listenByQUIC must exit and close listenConn itself.
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("listenByQUIC did not exit on context cancel")
	}

	rebound, err := net.ListenUDP("udp", proxyAddr)
	require.NoError(t, err, "listenByQUIC leaked listenConn after quicListener.Close()")
	require.NoError(t, rebound.Close())
}
