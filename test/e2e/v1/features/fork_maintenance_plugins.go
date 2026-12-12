package features

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"

	plugin "github.com/fatedier/frp/pkg/plugin/server"
	"github.com/fatedier/frp/test/e2e/framework"
	"github.com/fatedier/frp/test/e2e/framework/consts"
	"github.com/fatedier/frp/test/e2e/mock/server/httpserver"
	"github.com/fatedier/frp/test/e2e/pkg/cert"
	pluginpkg "github.com/fatedier/frp/test/e2e/pkg/plugin"
	"github.com/fatedier/frp/test/e2e/pkg/port"
	"github.com/fatedier/frp/test/e2e/pkg/process"
	"github.com/fatedier/frp/test/e2e/pkg/request"
)

const (
	fmPlugAdminUser = "admin"
	fmPlugAdminPass = "admin-pass-123"
)

type fmPlugV2Envelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

func fmPlugGenerateCert(commonName string, caKey, caCert []byte) (*cert.Artifacts, error) {
	gen := &cert.SelfSignedCertGenerator{}
	if len(caKey) > 0 && len(caCert) > 0 {
		gen.SetCA(caKey, caCert)
	}
	return gen.Generate(commonName)
}

func fmPlugNewTLSBackendCert(
	f *framework.Framework,
	commonName string,
) (tlsCfg *tls.Config, caFile string, caPool *x509.CertPool, artifactsCert, artifactsKey, artifactsCACert, artifactsCAKey []byte) {
	artifacts, err := fmPlugGenerateCert(commonName, nil, nil)
	framework.ExpectNoError(err)

	pair, err := tls.X509KeyPair(artifacts.Cert, artifacts.Key)
	framework.ExpectNoError(err)

	pool := x509.NewCertPool()
	framework.ExpectTrue(pool.AppendCertsFromPEM(artifacts.CACert), "append CA cert")

	caPath := f.WriteTempFile(fmt.Sprintf("ca-%s-%d.crt", strings.ReplaceAll(commonName, ".", "_"), f.AllocPort()), string(artifacts.CACert))
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pair},
	}, caPath, pool, artifacts.Cert, artifacts.Key, artifacts.CACert, artifacts.CAKey
}

func fmPlugStartHTTPSBackend(f *framework.Framework, portNum int, tlsCfg *tls.Config, handler http.Handler) {
	srv := httpserver.New(
		httpserver.WithBindPort(portNum),
		httpserver.WithTLSConfig(tlsCfg),
		httpserver.WithHandler(handler),
	)
	f.RunServer("", srv)
}

func fmPlugStartFRPSAndWaitTCP(f *framework.Framework, fileName, content string, readyPorts ...int) *process.Process {
	confPath := f.WriteTempFile(fileName, content)
	p, _, err := f.StartFrps("-c", confPath)
	framework.ExpectNoError(err)
	for _, rp := range readyPorts {
		framework.ExpectNoError(framework.WaitForTCPReady(net.JoinHostPort("127.0.0.1", strconv.Itoa(rp)), 5*time.Second))
	}
	return p
}

func fmPlugStartFRPCAndWaitLogs(f *framework.Framework, fileName, content string, patterns ...string) (*process.Process, string) {
	confPath := f.WriteTempFile(fileName, content)
	p, _, err := f.StartFrpc("-c", confPath)
	framework.ExpectNoError(err)
	for _, pat := range patterns {
		framework.ExpectNoError(p.WaitForOutput(pat, 1, 10*time.Second))
	}
	return p, confPath
}

func fmPlugHTTPDo(method, rawURL string, headers map[string]string, body []byte, tlsCfg *tls.Config, user, pass string) (int, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = strings.NewReader(string(body))
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, data, nil
}

func fmPlugWaitV2(portNum int, path string, tlsCfg *tls.Config, check func(*fmPlugV2Envelope) bool) *fmPlugV2Envelope {
	scheme := "http"
	if tlsCfg != nil {
		scheme = "https"
	}
	target := fmt.Sprintf("%s://127.0.0.1:%d%s", scheme, portNum, path)
	deadline := time.Now().Add(10 * time.Second)
	var last *fmPlugV2Envelope
	for {
		code, body, err := fmPlugHTTPDo(http.MethodGet, target, nil, nil, tlsCfg, fmPlugAdminUser, fmPlugAdminPass)
		if err == nil && code > 0 {
			var env fmPlugV2Envelope
			if json.Unmarshal(body, &env) == nil {
				last = &env
				if check(&env) {
					return &env
				}
			}
		}
		if time.Now().After(deadline) {
			return last
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// fmPlugSTUNServer implements a minimal dual-socket RFC 5389 STUN responder on 127.0.0.1
// for opaque-box XTCP testing without referencing unreleased M4 STUNServerPort symbols.
type fmPlugSTUNServer struct {
	primaryPort   int
	alternatePort int
	primaryConn   *net.UDPConn
	alternateConn *net.UDPConn
	stopCh        chan struct{}
	stopOnce      sync.Once
}

func fmPlugNewSTUNServer(primaryPort, alternatePort int) *fmPlugSTUNServer {
	return &fmPlugSTUNServer{
		primaryPort:   primaryPort,
		alternatePort: alternatePort,
		stopCh:        make(chan struct{}),
	}
}

func (s *fmPlugSTUNServer) BindAddr() string {
	return "127.0.0.1"
}

func (s *fmPlugSTUNServer) BindPort() int {
	return s.primaryPort
}

func (s *fmPlugSTUNServer) Run() error {
	pConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.primaryPort})
	if err != nil {
		return err
	}
	aConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.alternatePort})
	if err != nil {
		_ = pConn.Close()
		return err
	}
	s.primaryConn = pConn
	s.alternateConn = aConn

	go s.serve(s.primaryConn, true)
	go s.serve(s.alternateConn, false)
	return nil
}

func (s *fmPlugSTUNServer) Close() error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		if s.primaryConn != nil {
			_ = s.primaryConn.Close()
		}
		if s.alternateConn != nil {
			_ = s.alternateConn.Close()
		}
	})
	return nil
}

func (s *fmPlugSTUNServer) serve(conn *net.UDPConn, includeOtherAddr bool) {
	buf := make([]byte, 1500)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
				continue
			}
		}
		if n < 20 {
			continue
		}
		msgType := binary.BigEndian.Uint16(buf[0:2])
		cookie := binary.BigEndian.Uint32(buf[4:8])
		if msgType != 0x0001 || cookie != 0x2112a442 {
			continue
		}
		txnID := buf[8:20]
		resp := fmPlugBuildSTUNBindingSuccess(txnID, raddr, includeOtherAddr, s.alternatePort)
		if len(resp) > 0 {
			_, _ = conn.WriteToUDP(resp, raddr)
		}
	}
}

func fmPlugBuildSTUNBindingSuccess(txnID []byte, raddr *net.UDPAddr, includeOtherAddr bool, alternatePort int) []byte {
	ip4 := raddr.IP.To4()
	if ip4 == nil {
		return nil
	}
	// XOR-MAPPED-ADDRESS (0x0020): 4-byte attr header + 8-byte IPv4 body = 12 bytes
	xorAttr := make([]byte, 12)
	binary.BigEndian.PutUint16(xorAttr[0:2], 0x0020)
	binary.BigEndian.PutUint16(xorAttr[2:4], 8)
	xorAttr[4] = 0
	xorAttr[5] = 0x01 // IPv4
	binary.BigEndian.PutUint16(xorAttr[6:8], uint16(raddr.Port)^uint16(0x2112))
	cookieBytes := [4]byte{0x21, 0x12, 0xa4, 0x42}
	for i := range 4 {
		xorAttr[8+i] = ip4[i] ^ cookieBytes[i]
	}

	attrs := xorAttr
	if includeOtherAddr {
		// OTHER-ADDRESS (0x802c): un-XORed per RFC 5780 / golib stun decoder
		otherAttr := make([]byte, 12)
		binary.BigEndian.PutUint16(otherAttr[0:2], 0x802c)
		binary.BigEndian.PutUint16(otherAttr[2:4], 8)
		otherAttr[4] = 0
		otherAttr[5] = 0x01 // IPv4
		binary.BigEndian.PutUint16(otherAttr[6:8], uint16(alternatePort))
		copy(otherAttr[8:12], net.IPv4(127, 0, 0, 1).To4())
		attrs = append(attrs, otherAttr...)
	}

	msg := make([]byte, 20+len(attrs))
	binary.BigEndian.PutUint16(msg[0:2], 0x0101)
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(attrs)))
	binary.BigEndian.PutUint32(msg[4:8], 0x2112a442)
	copy(msg[8:20], txnID)
	copy(msg[20:], attrs)
	return msg
}

var _ = ginkgo.Describe("[Feature: ForkMaintenance-PluginsHTTP2HTTPS]", func() {
	f := framework.NewDefaultFramework()

	// F6 T1.1
	ginkgo.It("T1.1: http2https with valid trustedCaFile and hostHeaderRewrite returns 200 OK", func() {
		tlsCfg, caFile, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "backend.example.com")
		localPort := f.AllocPort()
		fmPlugStartHTTPSBackend(f, localPort, tlsCfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("host=" + r.Host))
		}))

		vhostHTTPPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPPort = %d
		`, vhostHTTPPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "h2hs-ca"
		type = "http"
		customDomains = ["front.example.com"]
		[proxies.plugin]
		type = "http2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "backend.example.com"
		trustedCaFile = %q
		`, localPort, caFile)

		f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).
			Port(vhostHTTPPort).
			RequestModify(func(r *request.Request) {
				r.HTTP().HTTPHost("front.example.com")
			}).
			Ensure(framework.ExpectResponseCode(http.StatusOK), func(resp *request.Response) bool {
				return string(resp.Content) == "host=backend.example.com"
			})
	})

	// F6 T1.2
	ginkgo.It("T1.2: https2https with valid trustedCaFile, hostHeaderRewrite, and custom crtPath/keyPath returns 200 OK", func() {
		backendTLS, caFile, caPool, _, _, caCertPEM, caKeyPEM := fmPlugNewTLSBackendCert(f, "backend.example.com")
		// Sign frontend cert using the SAME CA via SetCA(caKey, caCert) parameter order.
		frontendArtifacts, err := fmPlugGenerateCert("frontend.example.com", caKeyPEM, caCertPEM)
		framework.ExpectNoError(err)
		frontCrtPath := f.WriteTempFile("front.crt", string(frontendArtifacts.Cert))
		frontKeyPath := f.WriteTempFile("front.key", string(frontendArtifacts.Key))

		localPort := f.AllocPort()
		fmPlugStartHTTPSBackend(f, localPort, backendTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("https2https:" + r.Host))
		}))

		vhostHTTPSPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPSPort = %d
		`, vhostHTTPSPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "hs2hs-ca"
		type = "https"
		customDomains = ["frontend.example.com"]
		[proxies.plugin]
		type = "https2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "backend.example.com"
		trustedCaFile = %q
		crtPath = %q
		keyPath = %q
		`, localPort, caFile, frontCrtPath, frontKeyPath)

		f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).
			Port(vhostHTTPSPort).
			RequestModify(func(r *request.Request) {
				r.HTTPS().HTTPHost("frontend.example.com").TLSConfig(&tls.Config{
					MinVersion: tls.VersionTLS12,
					ServerName: "frontend.example.com",
					RootCAs:    caPool,
				})
			}).
			Ensure(framework.ExpectResponseCode(http.StatusOK), func(resp *request.Response) bool {
				return string(resp.Content) == "https2https:backend.example.com"
			})
	})

	// F6 T1.3
	ginkgo.It("T1.3: http2https with omitted trustedCaFile connects to self-signed HTTPS backend", func() {
		backendTLS, _, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "untrusted-self.example.com")
		localPort := f.AllocPort()
		fmPlugStartHTTPSBackend(f, localPort, backendTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("self-signed-ok"))
		}))

		vhostHTTPPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPPort = %d
		`, vhostHTTPPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "h2hs-noca"
		type = "http"
		customDomains = ["noca.example.com"]
		[proxies.plugin]
		type = "http2https"
		localAddr = "127.0.0.1:%d"
		`, localPort)

		f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).
			Port(vhostHTTPPort).
			RequestModify(func(r *request.Request) {
				r.HTTP().HTTPHost("noca.example.com")
			}).
			Ensure(framework.ExpectResponseCode(http.StatusOK), func(resp *request.Response) bool {
				return string(resp.Content) == "self-signed-ok"
			})
	})

	// F6 T1.4
	ginkgo.It("T1.4: https2https with omitted trustedCaFile and omitted crtPath/keyPath uses auto self-signed frontend", func() {
		backendTLS, _, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "self-backend.example.com")
		localPort := f.AllocPort()
		fmPlugStartHTTPSBackend(f, localPort, backendTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("auto-frontend-ok"))
		}))

		vhostHTTPSPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPSPort = %d
		`, vhostHTTPSPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "hs2hs-auto"
		type = "https"
		customDomains = ["autofront.example.com"]
		[proxies.plugin]
		type = "https2https"
		localAddr = "127.0.0.1:%d"
		`, localPort)

		f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).
			Port(vhostHTTPSPort).
			RequestModify(func(r *request.Request) {
				r.HTTPS().HTTPHost("autofront.example.com").TLSConfig(&tls.Config{
					MinVersion:         tls.VersionTLS12,
					ServerName:         "autofront.example.com",
					InsecureSkipVerify: true,
				})
			}).
			Ensure(framework.ExpectResponseCode(http.StatusOK), func(resp *request.Response) bool {
				return string(resp.Content) == "auto-frontend-ok"
			})
	})

	// F6 T1.5
	ginkgo.It("T1.5: http2https and https2https strip port from hostHeaderRewrite for SNI and apply requestHeaders.set", func() {
		backendTLS, caFile, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "sni-port.example.com")
		localPort := f.AllocPort()
		fmPlugStartHTTPSBackend(f, localPort, backendTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sni := ""
			if r.TLS != nil {
				sni = r.TLS.ServerName
			}
			_, _ = fmt.Fprintf(w, "sni=%s;host=%s;hdr=%s", sni, r.Host, r.Header.Get("X-Fork-Test"))
		}))

		vhostHTTPPort := f.AllocPort()
		vhostHTTPSPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPPort = %d
		vhostHTTPSPort = %d
		`, vhostHTTPPort, vhostHTTPSPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "h2hs-port"
		type = "http"
		customDomains = ["h2hs-port.example.com"]
		[proxies.plugin]
		type = "http2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "sni-port.example.com:8443"
		trustedCaFile = %q
		requestHeaders.set.x-fork-test = "v1-value"

		[[proxies]]
		name = "hs2hs-port"
		type = "https"
		customDomains = ["hs2hs-port.example.com"]
		[proxies.plugin]
		type = "https2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "sni-port.example.com:9443"
		trustedCaFile = %q
		requestHeaders.set.x-fork-test = "v2-value"
		`, localPort, caFile, localPort, caFile)

		f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).
			Port(vhostHTTPPort).
			RequestModify(func(r *request.Request) {
				r.HTTP().HTTPHost("h2hs-port.example.com")
			}).
			Ensure(framework.ExpectResponseCode(http.StatusOK), func(resp *request.Response) bool {
				return string(resp.Content) == "sni=sni-port.example.com;host=sni-port.example.com:8443;hdr=v1-value"
			})

		framework.NewRequestExpect(f).
			Port(vhostHTTPSPort).
			RequestModify(func(r *request.Request) {
				r.HTTPS().HTTPHost("hs2hs-port.example.com").TLSConfig(&tls.Config{
					MinVersion:         tls.VersionTLS12,
					ServerName:         "hs2hs-port.example.com",
					InsecureSkipVerify: true,
				})
			}).
			Ensure(framework.ExpectResponseCode(http.StatusOK), func(resp *request.Response) bool {
				return string(resp.Content) == "sni=sni-port.example.com;host=sni-port.example.com:9443;hdr=v2-value"
			})
	})

	// F6 T2.1
	ginkgo.It("T2.1: http2https with untrusted trustedCaFile returns 502 Bad Gateway", func() {
		backendTLS, _, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "backend.example.com")
		_, wrongCAFile, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "unrelated-ca.example.com")
		localPort := f.AllocPort()
		fmPlugStartHTTPSBackend(f, localPort, backendTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("should-not-reach"))
		}))

		vhostHTTPPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPPort = %d
		`, vhostHTTPPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "h2hs-wrong-ca"
		type = "http"
		customDomains = ["wrongca.example.com"]
		[proxies.plugin]
		type = "http2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "backend.example.com"
		trustedCaFile = %q
		`, localPort, wrongCAFile)

		f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).
			Port(vhostHTTPPort).
			RequestModify(func(r *request.Request) {
				r.HTTP().HTTPHost("wrongca.example.com")
			}).
			Ensure(framework.ExpectResponseCode(http.StatusBadGateway))
	})

	// F6 T2.2
	ginkgo.It("T2.2: https2https with untrusted trustedCaFile returns 502 Bad Gateway", func() {
		backendTLS, _, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "backend.example.com")
		_, wrongCAFile, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "unrelated-ca-2.example.com")
		localPort := f.AllocPort()
		fmPlugStartHTTPSBackend(f, localPort, backendTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("should-not-reach"))
		}))

		vhostHTTPSPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPSPort = %d
		`, vhostHTTPSPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "hs2hs-wrong-ca"
		type = "https"
		customDomains = ["wrongca-hs.example.com"]
		[proxies.plugin]
		type = "https2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "backend.example.com"
		trustedCaFile = %q
		`, localPort, wrongCAFile)

		f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).
			Port(vhostHTTPSPort).
			RequestModify(func(r *request.Request) {
				r.HTTPS().HTTPHost("wrongca-hs.example.com").TLSConfig(&tls.Config{
					MinVersion:         tls.VersionTLS12,
					ServerName:         "wrongca-hs.example.com",
					InsecureSkipVerify: true,
				})
			}).
			Ensure(framework.ExpectResponseCode(http.StatusBadGateway))
	})

	// F6 T2.3
	ginkgo.It("T2.3: http2https with valid trustedCaFile but SAN mismatch returns 502 Bad Gateway", func() {
		// Cert has DNS SANs: localhost, backend.example.com (no IP SAN 127.0.0.1, no wrong.example.com).
		backendTLS, caFile, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "backend.example.com")
		localPort := f.AllocPort()
		fmPlugStartHTTPSBackend(f, localPort, backendTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("should-not-reach"))
		}))

		vhostHTTPPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPPort = %d
		`, vhostHTTPPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "h2hs-san-omit"
		type = "http"
		customDomains = ["san-omit.example.com"]
		[proxies.plugin]
		type = "http2https"
		localAddr = "127.0.0.1:%d"
		trustedCaFile = %q

		[[proxies]]
		name = "h2hs-san-wrong"
		type = "http"
		customDomains = ["san-wrong.example.com"]
		[proxies.plugin]
		type = "http2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "wrong.example.com"
		trustedCaFile = %q
		`, localPort, caFile, localPort, caFile)

		f.RunProcesses(serverConf, []string{clientConf})

		for _, domain := range []string{"san-omit.example.com", "san-wrong.example.com"} {
			framework.NewRequestExpect(f).
				Port(vhostHTTPPort).
				RequestModify(func(r *request.Request) {
					r.HTTP().HTTPHost(domain)
				}).
				Ensure(framework.ExpectResponseCode(http.StatusBadGateway))
		}
	})

	// F6 T2.4
	ginkgo.It("T2.4: http2https and https2https with missing or corrupt PEM trustedCaFile fail proxy startup", func() {
		corruptCAPath := f.WriteTempFile("corrupt-ca.pem", "not-a-valid-pem-certificate")
		missingCAPath := filepath.Join(f.TempDirectory, "nonexistent-ca.pem")

		bindPort := f.AllocPort()
		vhostHTTPPort := f.AllocPort()
		vhostHTTPSPort := f.AllocPort()
		adminPort := f.AllocPort()
		localPort := f.AllocPort()

		fmPlugStartFRPSAndWaitTCP(f, "frps-badca.toml", fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		vhostHTTPPort = %d
		vhostHTTPSPort = %d
		log.level = "trace"
		`, bindPort, vhostHTTPPort, vhostHTTPSPort), bindPort)

		clientProc, _ := fmPlugStartFRPCAndWaitLogs(f, "frpc-badca.toml", fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		log.level = "trace"
		webServer.addr = "127.0.0.1"
		webServer.port = %d

		[[proxies]]
		name = "h2hs-missing-ca"
		type = "http"
		customDomains = ["missing.example.com"]
		[proxies.plugin]
		type = "http2https"
		localAddr = "127.0.0.1:%d"
		trustedCaFile = %q

		[[proxies]]
		name = "hs2hs-corrupt-ca"
		type = "https"
		customDomains = ["corrupt.example.com"]
		[proxies.plugin]
		type = "https2https"
		localAddr = "127.0.0.1:%d"
		trustedCaFile = %q
		`, bindPort, adminPort, localPort, missingCAPath, localPort, corruptCAPath),
			"start error", "read trusted CA file error", "failed to parse CA certificate")

		framework.ExpectTrue(clientProc.CountOutput("start error") >= 2, "expected start error for both proxies, output: %s", clientProc.Output())

		sdk := f.APIClientForFrpc(adminPort)
		gomega.Eventually(func(g gomega.Gomega) {
			st1, err := sdk.GetProxyStatus(context.Background(), "h2hs-missing-ca")
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(st1.Status).To(gomega.Equal("start error"))
			g.Expect(st1.Err).To(gomega.ContainSubstring("read trusted CA file error"))

			st2, err := sdk.GetProxyStatus(context.Background(), "hs2hs-corrupt-ca")
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(st2.Status).To(gomega.Equal("start error"))
			g.Expect(st2.Err).To(gomega.ContainSubstring("failed to parse CA certificate"))
		}, 10*time.Second, 150*time.Millisecond).Should(gomega.Succeed())
	})

	// F6 T2.5
	ginkgo.It("T2.5: https2https returns 421 Misdirected Request on SNI vs Host mismatch and verify rejects missing localAddr", func() {
		backendTLS, caFile, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "backend.example.com")
		localPort := f.AllocPort()
		fmPlugStartHTTPSBackend(f, localPort, backendTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))

		vhostHTTPSPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPSPort = %d
		`, vhostHTTPSPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "hs2hs-421"
		type = "https"
		customDomains = ["sni-a.example.com"]
		[proxies.plugin]
		type = "https2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "backend.example.com"
		trustedCaFile = %q
		`, localPort, caFile)

		f.RunProcesses(serverConf, []string{clientConf})

		// Matching SNI and Host -> 200 OK
		framework.NewRequestExpect(f).
			Port(vhostHTTPSPort).
			RequestModify(func(r *request.Request) {
				r.HTTPS().HTTPHost("sni-a.example.com").TLSConfig(&tls.Config{
					MinVersion:         tls.VersionTLS12,
					ServerName:         "sni-a.example.com",
					InsecureSkipVerify: true,
				})
			}).
			Ensure(framework.ExpectResponseCode(http.StatusOK))

		// Mismatched SNI (sni-a.example.com) vs HTTP Host (sni-b.example.com) -> 421 Misdirected Request
		framework.NewRequestExpect(f).
			Port(vhostHTTPSPort).
			RequestModify(func(r *request.Request) {
				r.HTTPS().HTTPHost("sni-b.example.com").TLSConfig(&tls.Config{
					MinVersion:         tls.VersionTLS12,
					ServerName:         "sni-a.example.com",
					InsecureSkipVerify: true,
				})
			}).
			Ensure(framework.ExpectResponseCode(http.StatusMisdirectedRequest))

		// Missing localAddr rejected by frpc verify for both http2https and https2https
		for _, pluginType := range []string{"http2https", "https2https"} {
			badCfgPath := f.WriteTempFile("missing-localaddr-"+pluginType+".toml", fmt.Sprintf(`
			serverAddr = "127.0.0.1"
			serverPort = 7000
			[[proxies]]
			name = "bad"
			type = "http"
			customDomains = ["bad.example.com"]
			[proxies.plugin]
			type = %q
			`, pluginType))
			_, out, err := f.RunFrpc("verify", "-c", badCfgPath)
			framework.ExpectNoError(err)
			framework.ExpectTrue(!strings.Contains(out, "syntax is ok"), "expected verify failure for %s, got: %s", pluginType, out)
			framework.ExpectContainSubstring(out, "localAddr is required")
		}
	})
})

var _ = ginkgo.Describe("[Feature: ForkMaintenance-ServerHTTPPlugins]", func() {
	f := framework.NewDefaultFramework()

	// F7 T1.1
	ginkgo.It("T1.1: Login admission allows valid client and rejects invalid client with reject_reason", func() {
		pluginPort := f.AllocPort()
		var loginCount atomic.Int32
		pluginSrv := pluginpkg.NewHTTPPluginServer(pluginPort, func() *plugin.Request {
			return &plugin.Request{Content: &plugin.LoginContent{}}
		}, func(req *plugin.Request) *plugin.Response {
			loginCount.Add(1)
			c := req.Content.(*plugin.LoginContent)
			if c.Metas["role"] == "allowed" {
				return &plugin.Response{Unchange: true}
			}
			return &plugin.Response{
				Reject:       true,
				RejectReason: "login denied by policy",
			}
		}, nil)
		f.RunServer("", pluginSrv)

		bindPort := f.AllocPort()
		fmPlugStartFRPSAndWaitTCP(f, "frps-login.toml", fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		detailedErrorsToClient = true
		log.level = "trace"

		[[httpPlugins]]
		name = "login-guard"
		addr = "127.0.0.1:%d"
		path = "/hook"
		ops = ["Login"]
		`, bindPort, pluginPort), bindPort)

		okPort := f.AllocPort()
		fmPlugStartFRPCAndWaitLogs(f, "frpc-login-ok.toml", fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		metadatas.role = "allowed"
		log.level = "trace"

		[[proxies]]
		name = "ok-tcp"
		type = "tcp"
		localPort = %d
		remotePort = %d
		`, bindPort, f.PortByName(framework.TCPEchoServerPort), okPort), "[ok-tcp] start proxy success")

		badPort := f.AllocPort()
		badProc, _ := fmPlugStartFRPCAndWaitLogs(f, "frpc-login-bad.toml", fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = true
		metadatas.role = "denied"
		log.level = "trace"

		[[proxies]]
		name = "bad-tcp"
		type = "tcp"
		localPort = %d
		remotePort = %d
		`, bindPort, f.PortByName(framework.TCPEchoServerPort), badPort), "login denied by policy")

		select {
		case <-badProc.Done():
		case <-time.After(5 * time.Second):
			framework.Failf("rejected frpc did not exit")
		}

		framework.NewRequestExpect(f).Port(okPort).Ensure()
		framework.NewRequestExpect(f).Port(badPort).ExpectError(true).Ensure()
		framework.ExpectTrue(loginCount.Load() >= 2)
	})

	// F7 T1.2
	ginkgo.It("T1.2: NewProxy, NewProxyResult, and CloseProxy complete lifecycle with remote_port mutation and teardown", func() {
		pluginPort := f.AllocPort()
		mutatedPort := f.AllocPort()

		var mu sync.Mutex
		var newProxyAttemptID string
		var resultEvents []plugin.NewProxyResultContent
		var closeEvents []plugin.CloseProxyContent

		pluginSrv := pluginpkg.NewHTTPPluginServer(pluginPort, func() *plugin.Request {
			return &plugin.Request{Content: new(json.RawMessage)}
		}, func(req *plugin.Request) *plugin.Response {
			raw := *req.Content.(*json.RawMessage)
			switch req.Op {
			case plugin.OpNewProxy:
				var c plugin.NewProxyContent
				framework.ExpectNoError(json.Unmarshal(raw, &c))
				mu.Lock()
				newProxyAttemptID = c.AttemptID
				mu.Unlock()
				c.RemotePort = mutatedPort
				return &plugin.Response{Unchange: false, Content: &c}
			case plugin.OpNewProxyResult:
				var c plugin.NewProxyResultContent
				framework.ExpectNoError(json.Unmarshal(raw, &c))
				mu.Lock()
				resultEvents = append(resultEvents, c)
				mu.Unlock()
				return &plugin.Response{Unchange: true}
			case plugin.OpCloseProxy:
				var c plugin.CloseProxyContent
				framework.ExpectNoError(json.Unmarshal(raw, &c))
				mu.Lock()
				closeEvents = append(closeEvents, c)
				mu.Unlock()
				return &plugin.Response{Unchange: true}
			default:
				return &plugin.Response{Unchange: true}
			}
		}, nil)
		f.RunServer("", pluginSrv)

		bindPort := f.AllocPort()
		fmPlugStartFRPSAndWaitTCP(f, "frps-lifecycle.toml", fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		log.level = "trace"

		[[httpPlugins]]
		name = "lifecycle"
		addr = "127.0.0.1:%d"
		path = "/hook"
		ops = ["NewProxy", "NewProxyResult", "CloseProxy"]
		`, bindPort, pluginPort), bindPort)

		clientProc, _ := fmPlugStartFRPCAndWaitLogs(f, "frpc-lifecycle.toml", fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		log.level = "trace"

		[[proxies]]
		name = "mutated-tcp"
		type = "tcp"
		localPort = %d
		remotePort = 0
		`, bindPort, f.PortByName(framework.TCPEchoServerPort)), "[mutated-tcp] start proxy success")

		framework.NewRequestExpect(f).Port(mutatedPort).Ensure()

		gomega.Eventually(func(g gomega.Gomega) {
			mu.Lock()
			defer mu.Unlock()
			g.Expect(resultEvents).To(gomega.HaveLen(1))
			g.Expect(resultEvents[0].Admitted).To(gomega.BeTrue())
			g.Expect(resultEvents[0].ProxyName).To(gomega.Equal("mutated-tcp"))
			g.Expect(resultEvents[0].AttemptID).To(gomega.Equal(newProxyAttemptID))
			g.Expect(newProxyAttemptID).To(gomega.HaveLen(32))
		}, 5*time.Second, 50*time.Millisecond).Should(gomega.Succeed())

		_ = clientProc.Stop()
		select {
		case <-clientProc.Done():
		case <-time.After(5 * time.Second):
			framework.Failf("frpc did not stop")
		}

		gomega.Eventually(func(g gomega.Gomega) {
			mu.Lock()
			defer mu.Unlock()
			g.Expect(closeEvents).To(gomega.HaveLen(1))
			g.Expect(closeEvents[0].ProxyName).To(gomega.Equal("mutated-tcp"))
			g.Expect(closeEvents[0].AttemptID).To(gomega.Equal(newProxyAttemptID))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.Succeed())
	})

	// F7 T1.3
	ginkgo.It("T1.3: Ping and NewWorkConn ops receive valid JSON schemas and X-Frp-Reqid header", func() {
		pluginPort := f.AllocPort()
		var mu sync.Mutex
		var pingReqid, workReqid string
		var pingPrivilege string
		var pingTimestamp int64
		var workRunID string
		var workTimestamp int64

		srv := httpserver.New(
			httpserver.WithBindPort(pluginPort),
			httpserver.WithHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reqid := r.Header.Get("X-Frp-Reqid")
				body, err := io.ReadAll(r.Body)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				var req struct {
					Version string          `json:"version"`
					Op      string          `json:"op"`
					Content json.RawMessage `json:"content"`
				}
				if err := json.Unmarshal(body, &req); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				switch req.Op {
				case plugin.OpPing:
					var c plugin.PingContent
					if json.Unmarshal(req.Content, &c) == nil {
						pingReqid = reqid
						pingPrivilege = c.PrivilegeKey
						pingTimestamp = c.Timestamp
					}
				case plugin.OpNewWorkConn:
					var c plugin.NewWorkConnContent
					if json.Unmarshal(req.Content, &c) == nil {
						workReqid = reqid
						workRunID = c.RunID
						workTimestamp = c.Timestamp
					}
				}
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"unchange":true}`))
			})),
		)
		f.RunServer("", srv)

		remotePort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		[[httpPlugins]]
		name = "ping-workconn"
		addr = "127.0.0.1:%d"
		path = "/hook"
		ops = ["Ping", "NewWorkConn"]
		`, pluginPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.heartbeatInterval = 1
		auth.additionalScopes = ["HeartBeats", "NewWorkConns"]

		[[proxies]]
		name = "tcp-ping"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = %d
		`, framework.TCPEchoServerPort, remotePort)

		f.RunProcesses(serverConf, []string{clientConf})
		framework.NewRequestExpect(f).Port(remotePort).Ensure()

		gomega.Eventually(func(g gomega.Gomega) {
			mu.Lock()
			defer mu.Unlock()
			g.Expect(pingReqid).NotTo(gomega.BeEmpty())
			g.Expect(pingPrivilege).NotTo(gomega.BeEmpty())
			g.Expect(pingTimestamp).To(gomega.BeNumerically(">", 0))
			g.Expect(workReqid).NotTo(gomega.BeEmpty())
			g.Expect(workRunID).NotTo(gomega.BeEmpty())
			g.Expect(workTimestamp).To(gomega.BeNumerically(">", 0))
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())
	})

	// F7 T1.4
	ginkgo.It("T1.4: NewUserConn admission allows authorized connection and rejects unauthorized TCP connection", func() {
		pluginPort := f.AllocPort()
		var allowNext atomic.Bool
		allowNext.Store(true)

		var seenRemoteAddr atomic.Value
		pluginSrv := pluginpkg.NewHTTPPluginServer(pluginPort, func() *plugin.Request {
			return &plugin.Request{Content: &plugin.NewUserConnContent{}}
		}, func(req *plugin.Request) *plugin.Response {
			c := req.Content.(*plugin.NewUserConnContent)
			seenRemoteAddr.Store(c.RemoteAddr)
			if allowNext.Load() {
				return &plugin.Response{Unchange: true}
			}
			return &plugin.Response{Reject: true, RejectReason: "connection blocked"}
		}, nil)
		f.RunServer("", pluginSrv)

		remotePort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		[[httpPlugins]]
		name = "userconn-guard"
		addr = "127.0.0.1:%d"
		path = "/hook"
		ops = ["NewUserConn"]
		`, pluginPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "tcp-userconn"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = %d
		`, framework.TCPEchoServerPort, remotePort)

		f.RunProcesses(serverConf, []string{clientConf})

		// Allowed
		framework.NewRequestExpect(f).Port(remotePort).Ensure()
		val, _ := seenRemoteAddr.Load().(string)
		framework.ExpectNotEqual("", val)

		// Rejected
		allowNext.Store(false)
		framework.NewRequestExpect(f).Port(remotePort).ExpectError(true).Ensure()
	})

	// F7 T1.5
	ginkgo.It("T1.5: multi-plugin chain executes in configured order and preserves query parameters in path", func() {
		portA := f.AllocPort()
		portB := f.AllocPort()
		mutatedPort := f.AllocPort()

		var mu sync.Mutex
		var order []string
		var tokenA, tokenB, opA, opB, verA string
		var seenRemotePortInB int

		makeServer := func(portNum int, label string) *httpserver.Server {
			return httpserver.New(
				httpserver.WithBindPort(portNum),
				httpserver.WithHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					var req struct {
						Version string                 `json:"version"`
						Op      string                 `json:"op"`
						Content plugin.NewProxyContent `json:"content"`
					}
					framework.ExpectNoError(json.Unmarshal(body, &req))

					mu.Lock()
					order = append(order, label)
					if label == "A" {
						tokenA = r.URL.Query().Get("token")
						opA = r.URL.Query().Get("op")
						verA = r.URL.Query().Get("version")
						req.Content.RemotePort = mutatedPort
					} else {
						tokenB = r.URL.Query().Get("token")
						opB = r.URL.Query().Get("op")
						seenRemotePortInB = req.Content.RemotePort
					}
					mu.Unlock()

					resp := plugin.Response{Unchange: false, Content: &req.Content}
					if label == "B" {
						resp = plugin.Response{Unchange: true}
					}
					out, _ := json.Marshal(resp)
					_, _ = w.Write(out)
				})),
			)
		}
		f.RunServer("", makeServer(portA, "A"))
		f.RunServer("", makeServer(portB, "B"))

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		[[httpPlugins]]
		name = "plugin-a"
		addr = "127.0.0.1:%d"
		path = "/hook?token=abc"
		ops = ["NewProxy"]

		[[httpPlugins]]
		name = "plugin-b"
		addr = "127.0.0.1:%d"
		path = "/hook?token=xyz"
		ops = ["NewProxy"]
		`, portA, portB)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "chain-tcp"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = 0
		`, framework.TCPEchoServerPort)

		f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).Port(mutatedPort).Ensure()

		mu.Lock()
		defer mu.Unlock()
		framework.ExpectEqual([]string{"A", "B"}, order)
		framework.ExpectEqual("abc", tokenA)
		framework.ExpectEqual("xyz", tokenB)
		framework.ExpectEqual(plugin.OpNewProxy, opA)
		framework.ExpectEqual(plugin.OpNewProxy, opB)
		framework.ExpectEqual("0.1.0", verA)
		framework.ExpectEqual(mutatedPort, seenRemotePortInB)
	})

	// F7 T2.1
	ginkgo.It("T2.1: NewProxyResult rejection and HTTP 500 roll back tentative proxy and trigger compensating CloseProxy", func() {
		pluginPort := f.AllocPort()
		var mu sync.Mutex
		results := map[string]plugin.NewProxyResultContent{}
		closes := map[string]plugin.CloseProxyContent{}

		srv := httpserver.New(
			httpserver.WithBindPort(pluginPort),
			httpserver.WithHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				var req struct {
					Op      string          `json:"op"`
					Content json.RawMessage `json:"content"`
				}
				framework.ExpectNoError(json.Unmarshal(body, &req))
				switch req.Op {
				case plugin.OpNewProxyResult:
					var c plugin.NewProxyResultContent
					framework.ExpectNoError(json.Unmarshal(req.Content, &c))
					mu.Lock()
					results[c.ProxyName] = c
					mu.Unlock()
					if c.ProxyName == "pxy-500" {
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					_, _ = w.Write([]byte(`{"reject":true,"reject_reason":"rollback-reject"}`))
				case plugin.OpCloseProxy:
					var c plugin.CloseProxyContent
					framework.ExpectNoError(json.Unmarshal(req.Content, &c))
					mu.Lock()
					closes[c.ProxyName] = c
					mu.Unlock()
					_, _ = w.Write([]byte(`{"unchange":true}`))
				}
			})),
		)
		f.RunServer("", srv)

		bindPort := f.AllocPort()
		remoteReject := f.AllocPort()
		remote500 := f.AllocPort()

		fmPlugStartFRPSAndWaitTCP(f, "frps-rollback.toml", fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		detailedErrorsToClient = true
		log.level = "trace"

		[[httpPlugins]]
		name = "rollback"
		addr = "127.0.0.1:%d"
		path = "/hook"
		ops = ["NewProxyResult", "CloseProxy"]
		`, bindPort, pluginPort), bindPort)

		clientProc, _ := fmPlugStartFRPCAndWaitLogs(f, "frpc-rollback.toml", fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		log.level = "trace"

		[[proxies]]
		name = "pxy-reject"
		type = "tcp"
		localPort = %d
		remotePort = %d

		[[proxies]]
		name = "pxy-500"
		type = "tcp"
		localPort = %d
		remotePort = %d
		`, bindPort, f.PortByName(framework.TCPEchoServerPort), remoteReject,
			f.PortByName(framework.TCPEchoServerPort), remote500),
			"rollback-reject", "result plugin delivery failed")
		_ = clientProc

		gomega.Eventually(func(g gomega.Gomega) {
			mu.Lock()
			defer mu.Unlock()
			g.Expect(results).To(gomega.HaveKey("pxy-reject"))
			g.Expect(results).To(gomega.HaveKey("pxy-500"))
			g.Expect(closes).To(gomega.HaveKey("pxy-reject"))
			g.Expect(closes).To(gomega.HaveKey("pxy-500"))
			g.Expect(closes["pxy-reject"].AttemptID).To(gomega.Equal(results["pxy-reject"].AttemptID))
			g.Expect(closes["pxy-500"].AttemptID).To(gomega.Equal(results["pxy-500"].AttemptID))
			g.Expect(results["pxy-reject"].Admitted).To(gomega.BeTrue())
			g.Expect(results["pxy-500"].Admitted).To(gomega.BeTrue())
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.Succeed())

		framework.NewRequestExpect(f).Port(remoteReject).ExpectError(true).Ensure()
		framework.NewRequestExpect(f).Port(remote500).ExpectError(true).Ensure()
	})

	// F7 T2.2
	ginkgo.It("T2.2: frps verify rejects NewProxyResult without CloseProxy, unknown op, and insufficient heartbeatTimeout", func() {
		cases := []struct {
			name   string
			conf   string
			substr string
		}{
			{
				name: "NewProxyResult without CloseProxy",
				conf: `
				bindPort = 7000
				[[httpPlugins]]
				name = "bad-rollback"
				addr = "127.0.0.1:9000"
				path = "/hook"
				ops = ["NewProxyResult"]
				`,
				substr: "requires CloseProxy for admission rollback",
			},
			{
				name: "unknown op",
				conf: `
				bindPort = 7000
				[[httpPlugins]]
				name = "bad-op"
				addr = "127.0.0.1:9000"
				path = "/hook"
				ops = ["BogusOp"]
				`,
				substr: "invalid http plugin ops",
			},
			{
				name: "heartbeatTimeout <= (newProxy + newProxyResult) * 25",
				conf: `
				bindPort = 7000
				transport.tcpMux = false
				transport.heartbeatTimeout = 50
				[[httpPlugins]]
				name = "budget"
				addr = "127.0.0.1:9000"
				path = "/hook"
				ops = ["NewProxy", "NewProxyResult", "CloseProxy"]
				`,
				substr: "transport.heartbeatTimeout 50s must exceed aggregate synchronous NewProxy callback budget 50s",
			},
		}

		for i, tc := range cases {
			p := f.WriteTempFile(fmt.Sprintf("frps-plugin-verify-%d.toml", i), tc.conf)
			_, out, err := f.RunFrps("verify", "-c", p)
			framework.ExpectNoError(err)
			framework.ExpectTrue(!strings.Contains(out, "syntax is ok"), "case %s should fail verify, got: %s", tc.name, out)
			framework.ExpectContainSubstring(out, tc.substr, "case %s", tc.name)
		}
	})

	// F7 T2.3
	ginkgo.It(`T2.3: malformed JSON ("unchange": "false"), HTTP 500, and HTTP 302 redirect fail plugin op cleanly`, func() {
		pluginPort := f.AllocPort()
		var mode atomic.Int32 // 0=allow, 1=string-unchange, 2=http500, 3=redirect
		var redirectTargetHit atomic.Bool
		var closeAttempts atomic.Int32

		srv := httpserver.New(
			httpserver.WithBindPort(pluginPort),
			httpserver.WithHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirected" {
					redirectTargetHit.Store(true)
					_, _ = w.Write([]byte(`{"unchange":true}`))
					return
				}
				op := r.URL.Query().Get("op")
				if op == plugin.OpCloseProxy {
					closeAttempts.Add(1)
					http.Redirect(w, r, "/redirected", http.StatusFound)
					return
				}
				switch mode.Load() {
				case 0:
					_, _ = w.Write([]byte(`{"unchange":true}`))
				case 1:
					// Per doc/server_plugin.md:64 typo ("unchange": "false" as string instead of bool)
					_, _ = w.Write([]byte(`{"reject":false,"unchange":"false","content":{}}`))
				case 2:
					w.WriteHeader(http.StatusInternalServerError)
				}
			})),
		)
		f.RunServer("", srv)

		remotePort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		[[httpPlugins]]
		name = "malformed-test"
		addr = "127.0.0.1:%d"
		path = "/hook"
		ops = ["NewUserConn", "CloseProxy"]
		`, pluginPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "tcp-malformed"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = %d
		`, framework.TCPEchoServerPort, remotePort)

		_, clients := f.RunProcesses(serverConf, []string{clientConf})

		// Sanity: mode 0 allows
		framework.NewRequestExpect(f).Port(remotePort).Ensure()

		// Mode 1: "unchange": "false" string fails JSON unmarshal cleanly
		mode.Store(1)
		framework.NewRequestExpect(f).Port(remotePort).ExpectError(true).Ensure()

		// Mode 2: HTTP 500 fails cleanly
		mode.Store(2)
		framework.NewRequestExpect(f).Port(remotePort).ExpectError(true).Ensure()

		// CloseProxy receives 302 redirect: frps must NOT follow redirect and must treat 302 as terminal (no retry storm)
		_ = clients[0].Stop()
		gomega.Eventually(closeAttempts.Load, 5*time.Second, 50*time.Millisecond).Should(gomega.Equal(int32(1)))
		time.Sleep(400 * time.Millisecond)
		framework.ExpectEqual(int32(1), closeAttempts.Load())
		framework.ExpectTrue(!redirectTargetHit.Load(), "CloseProxy must not follow HTTP 302 redirect")
	})

	// F7 T2.4
	ginkgo.It("T2.4: NewProxy attempt_id tampering is overridden by frps before NewProxyResult", func() {
		pluginPort := f.AllocPort()
		mutatedPort := f.AllocPort()
		var mu sync.Mutex
		var originalAttemptID string
		var resultAttemptID string
		var closeAttemptID string

		pluginSrv := pluginpkg.NewHTTPPluginServer(pluginPort, func() *plugin.Request {
			return &plugin.Request{Content: new(json.RawMessage)}
		}, func(req *plugin.Request) *plugin.Response {
			raw := *req.Content.(*json.RawMessage)
			switch req.Op {
			case plugin.OpNewProxy:
				var c plugin.NewProxyContent
				framework.ExpectNoError(json.Unmarshal(raw, &c))
				mu.Lock()
				originalAttemptID = c.AttemptID
				mu.Unlock()
				c.AttemptID = "tampered-attempt-id-00000000000000"
				c.RemotePort = mutatedPort
				return &plugin.Response{Unchange: false, Content: &c}
			case plugin.OpNewProxyResult:
				var c plugin.NewProxyResultContent
				framework.ExpectNoError(json.Unmarshal(raw, &c))
				mu.Lock()
				resultAttemptID = c.AttemptID
				mu.Unlock()
				return &plugin.Response{Unchange: true}
			case plugin.OpCloseProxy:
				var c plugin.CloseProxyContent
				framework.ExpectNoError(json.Unmarshal(raw, &c))
				mu.Lock()
				closeAttemptID = c.AttemptID
				mu.Unlock()
				return &plugin.Response{Unchange: true}
			default:
				return &plugin.Response{Unchange: true}
			}
		}, nil)
		f.RunServer("", pluginSrv)

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		[[httpPlugins]]
		name = "tamper-guard"
		addr = "127.0.0.1:%d"
		path = "/hook"
		ops = ["NewProxy", "NewProxyResult", "CloseProxy"]
		`, pluginPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "tamper-tcp"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = 0
		`, framework.TCPEchoServerPort)

		_, clients := f.RunProcesses(serverConf, []string{clientConf})
		framework.NewRequestExpect(f).Port(mutatedPort).Ensure()

		gomega.Eventually(func(g gomega.Gomega) {
			mu.Lock()
			defer mu.Unlock()
			g.Expect(originalAttemptID).To(gomega.HaveLen(32))
			g.Expect(resultAttemptID).To(gomega.Equal(originalAttemptID))
			g.Expect(resultAttemptID).NotTo(gomega.ContainSubstring("tampered"))
		}, 5*time.Second, 50*time.Millisecond).Should(gomega.Succeed())

		_ = clients[0].Stop()
		gomega.Eventually(func(g gomega.Gomega) {
			mu.Lock()
			defer mu.Unlock()
			g.Expect(closeAttemptID).To(gomega.Equal(originalAttemptID))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.Succeed())
	})

	// F7 T2.5
	ginkgo.It("T2.5: NewUserConn enforces 25s HTTPPluginRequestTimeout ceiling while 1.5s slow-normal succeeds", func() {
		pluginPort := f.AllocPort()
		var slowHungMode atomic.Bool
		ctxCanceledCh := make(chan time.Duration, 1)
		var fallbackHit atomic.Bool

		srv := httpserver.New(
			httpserver.WithBindPort(pluginPort),
			httpserver.WithHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Drain and close request body so net/http starts backgroundRead()
				// and cancels r.Context() immediately when frps aborts the connection.
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()

				if !slowHungMode.Load() {
					select {
					case <-time.After(1500 * time.Millisecond):
						_, _ = w.Write([]byte(`{"unchange":true}`))
					case <-r.Context().Done():
						w.WriteHeader(http.StatusRequestTimeout)
					}
					return
				}

				start := time.Now()
				select {
				case <-r.Context().Done():
					ctxCanceledCh <- time.Since(start)
				case <-time.After(35 * time.Second):
					fallbackHit.Store(true)
					_, _ = w.Write([]byte(`{"unchange":true}`))
				}
			})),
		)
		f.RunServer("", srv)

		remotePort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		[[httpPlugins]]
		name = "slow-userconn"
		addr = "127.0.0.1:%d"
		path = "/hook"
		ops = ["NewUserConn"]
		`, pluginPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "tcp-timeout"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = %d
		`, framework.TCPEchoServerPort, remotePort)

		f.RunProcesses(serverConf, []string{clientConf})

		// 1.5s slow-normal succeeds without premature timeout
		framework.NewRequestExpect(f).
			Port(remotePort).
			RequestModify(func(r *request.Request) {
				r.TCP().Timeout(5 * time.Second)
			}).
			Ensure()

		// Hung NewUserConn is cancelled by frps at ~25s and user TCP connection is closed
		slowHungMode.Store(true)
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(remotePort)), 2*time.Second)
		framework.ExpectNoError(err)
		defer conn.Close()

		_ = conn.SetReadDeadline(time.Now().Add(32 * time.Second))
		readStart := time.Now()
		buf := make([]byte, 16)
		_, readErr := conn.Read(buf)
		readElapsed := time.Since(readStart)

		framework.ExpectTrue(readErr != nil, "expected user connection close after 25s plugin timeout")
		framework.ExpectTrue(readElapsed >= 23*time.Second && readElapsed <= 29*time.Second,
			"expected user conn close near 25s, got %s (err=%v)", readElapsed, readErr)

		select {
		case cancelElapsed := <-ctxCanceledCh:
			framework.ExpectTrue(cancelElapsed >= 23*time.Second && cancelElapsed <= 28*time.Second,
				"expected r.Context().Done() near 25s, got %s", cancelElapsed)
		case <-time.After(3 * time.Second):
			framework.Failf("timed out waiting for plugin request context cancellation")
		}
		framework.ExpectTrue(!fallbackHit.Load(), "35s fallback must not fire before 25s HTTPPluginRequestTimeout")
	})
})

var _ = ginkgo.Describe("[Feature: ForkMaintenance-ConfigXTCPSTUN]", func() {
	f := framework.NewDefaultFramework()

	// F8 T1.1
	ginkgo.It("T1.1: complex nested YAML config with quic, webServer, allowPorts, httpPlugins, and proxies works end-to-end", func() {
		bindPort := f.AllocPort()
		webPort := f.AllocPort()
		pluginPort := f.AllocPort()
		remotePort := f.AllocPort()

		var newProxyCalled, newUserConnCalled atomic.Bool
		pluginSrv := pluginpkg.NewHTTPPluginServer(pluginPort, func() *plugin.Request {
			return &plugin.Request{Content: new(json.RawMessage)}
		}, func(req *plugin.Request) *plugin.Response {
			switch req.Op {
			case plugin.OpNewProxy:
				newProxyCalled.Store(true)
			case plugin.OpNewUserConn:
				newUserConnCalled.Store(true)
			}
			return &plugin.Response{Unchange: true}
		}, nil)
		f.RunServer("", pluginSrv)

		serverYAML := fmt.Sprintf(`
bindAddr: 127.0.0.1
bindPort: %d
quicBindPort: %d
log:
  level: trace
transport:
  quic:
    keepalivePeriod: 10
    maxIdleTimeout: 30
    maxIncomingStreams: 100
    enableDatagrams: true
webServer:
  addr: 127.0.0.1
  port: %d
  user: %s
  password: %s
allowPorts:
  - start: %d
    end: %d
httpPlugins:
  - name: yaml-guard
    addr: 127.0.0.1:%d
    path: /hook
    ops:
      - NewProxy
      - NewUserConn
`, bindPort, bindPort, webPort, fmPlugAdminUser, fmPlugAdminPass, remotePort, remotePort, pluginPort)

		fmPlugStartFRPSAndWaitTCP(f, "frps-complex.yaml", serverYAML, bindPort, webPort)

		clientYAML := fmt.Sprintf(`
serverAddr: 127.0.0.1
serverPort: %d
loginFailExit: false
log:
  level: trace
transport:
  protocol: quic
  wireProtocol: v2
  quic:
    keepalivePeriod: 10
    maxIdleTimeout: 30
    maxIncomingStreams: 100
    enableDatagrams: true
proxies:
  - name: yaml-quic-tcp
    type: tcp
    localIP: 127.0.0.1
    localPort: %d
    remotePort: %d
    transport:
      useEncryption: true
      useCompression: true
`, bindPort, f.PortByName(framework.TCPEchoServerPort), remotePort)

		fmPlugStartFRPCAndWaitLogs(f, "frpc-complex.yaml", clientYAML, "[yaml-quic-tcp] start proxy success")

		framework.NewRequestExpect(f).Port(remotePort).Ensure()
		framework.ExpectTrue(newProxyCalled.Load())
		framework.ExpectTrue(newUserConnCalled.Load())

		env := fmPlugWaitV2(webPort, "/api/v2/proxies?type=tcp", nil, func(e *fmPlugV2Envelope) bool {
			return e.Code == 200 && strings.Contains(string(e.Data), "yaml-quic-tcp")
		})
		framework.ExpectTrue(env != nil && env.Code == 200)
	})

	// F8 T1.2
	ginkgo.It("T1.2: complex nested JSON config works end-to-end", func() {
		bindPort := f.AllocPort()
		webPort := f.AllocPort()
		tcpRemotePort := f.AllocPort()
		udpRemotePort := f.AllocPort()

		serverObj := map[string]any{
			"bindAddr":    "127.0.0.1",
			"bindPort":    bindPort,
			"kcpBindPort": bindPort,
			"log":         map[string]any{"level": "trace"},
			"transport":   map[string]any{"tcpMux": true},
			"webServer": map[string]any{
				"addr":     "127.0.0.1",
				"port":     webPort,
				"user":     fmPlugAdminUser,
				"password": fmPlugAdminPass,
			},
			"allowPorts": []map[string]any{
				{"single": tcpRemotePort},
				{"single": udpRemotePort},
			},
		}
		serverBytes, err := json.MarshalIndent(serverObj, "", "  ")
		framework.ExpectNoError(err)
		fmPlugStartFRPSAndWaitTCP(f, "frps-complex.json", string(serverBytes), bindPort, webPort)

		clientObj := map[string]any{
			"serverAddr":    "127.0.0.1",
			"serverPort":    bindPort,
			"clientID":      "json-kcp-client",
			"loginFailExit": false,
			"log":           map[string]any{"level": "trace"},
			"transport": map[string]any{
				"protocol":     "kcp",
				"wireProtocol": "v2",
				"tcpMux":       true,
			},
			"proxies": []map[string]any{
				{
					"name":       "json-tcp",
					"type":       "tcp",
					"localIP":    "127.0.0.1",
					"localPort":  f.PortByName(framework.TCPEchoServerPort),
					"remotePort": tcpRemotePort,
				},
				{
					"name":       "json-udp",
					"type":       "udp",
					"localIP":    "127.0.0.1",
					"localPort":  f.PortByName(framework.UDPEchoServerPort),
					"remotePort": udpRemotePort,
				},
			},
		}
		clientBytes, err := json.MarshalIndent(clientObj, "", "  ")
		framework.ExpectNoError(err)
		fmPlugStartFRPCAndWaitLogs(f, "frpc-complex.json", string(clientBytes), "[json-tcp] start proxy success", "[json-udp] start proxy success")

		framework.NewRequestExpect(f).Port(tcpRemotePort).Ensure()
		framework.NewRequestExpect(f).Protocol("udp").Port(udpRemotePort).EnsureEventually(5*time.Second, 150*time.Millisecond)

		env := fmPlugWaitV2(webPort, "/api/v2/clients?clientID=json-kcp-client", nil, func(e *fmPlugV2Envelope) bool {
			return e.Code == 200 && strings.Contains(string(e.Data), `"wireProtocol":"v2"`)
		})
		framework.ExpectTrue(env != nil && env.Code == 200)
	})

	// F8 T1.3
	ginkgo.It("T1.3: frps verify and frpc verify pass on valid TOML, YAML, and JSON configs", func() {
		serverConfigs := map[string]string{
			"frps.toml": "bindAddr = \"127.0.0.1\"\nbindPort = 7000\n",
			"frps.yaml": "bindAddr: 127.0.0.1\nbindPort: 7000\n",
			"frps.json": `{"bindAddr":"127.0.0.1","bindPort":7000}`,
		}
		for name, cfg := range serverConfigs {
			p := f.WriteTempFile(name, cfg)
			_, out, err := f.RunFrps("verify", "-c", p)
			framework.ExpectNoError(err)
			framework.ExpectContainSubstring(out, "syntax is ok", "server %s: %s", name, out)
		}

		clientConfigs := map[string]string{
			"frpc.toml": "serverAddr = \"127.0.0.1\"\nserverPort = 7000\n",
			"frpc.yaml": "serverAddr: 127.0.0.1\nserverPort: 7000\n",
			"frpc.json": `{"serverAddr":"127.0.0.1","serverPort":7000}`,
		}
		for name, cfg := range clientConfigs {
			p := f.WriteTempFile(name, cfg)
			_, out, err := f.RunFrpc("verify", "-c", p)
			framework.ExpectNoError(err)
			framework.ExpectContainSubstring(out, "syntax is ok", "client %s: %s", name, out)
		}
	})

	// F8 T1.4
	ginkgo.It("T1.4: includes and Go template Envs work across YAML and TOML configs", func() {
		bindPort := f.AllocPort()
		remoteYAMLPort := f.AllocPort()
		remoteTOMLPort := f.AllocPort()

		f.SetEnvs([]string{"FM_E2E_TOKEN=tok-env-987"})

		serverYAML := fmt.Sprintf(`
bindAddr: 127.0.0.1
bindPort: %d
auth:
  token: "{{ .Envs.FM_E2E_TOKEN }}"
log:
  level: trace
`, bindPort)
		fmPlugStartFRPSAndWaitTCP(f, "frps-env.yaml", serverYAML, bindPort)

		incYAML := f.WriteTempFile("inc-proxy.yaml", fmt.Sprintf(`
proxies:
  - name: inc-yaml-tcp
    type: tcp
    localPort: %d
    remotePort: %d
`, f.PortByName(framework.TCPEchoServerPort), remoteYAMLPort))

		incTOML := f.WriteTempFile("inc-proxy.toml", fmt.Sprintf(`
[[proxies]]
name = "inc-toml-tcp"
type = "tcp"
localPort = %d
remotePort = %d
`, f.PortByName(framework.TCPEchoServerPort), remoteTOMLPort))

		clientYAML := fmt.Sprintf(`
serverAddr: 127.0.0.1
serverPort: %d
auth:
  token: "{{ .Envs.FM_E2E_TOKEN }}"
includes:
  - %q
  - %q
log:
  level: trace
`, bindPort, incYAML, incTOML)

		fmPlugStartFRPCAndWaitLogs(f, "frpc-env.yaml", clientYAML, "[inc-yaml-tcp] start proxy success", "[inc-toml-tcp] start proxy success")

		framework.NewRequestExpect(f).Port(remoteYAMLPort).Ensure()
		framework.NewRequestExpect(f).Port(remoteTOMLPort).Ensure()
	})

	// F8 T1.5
	ginkgo.It("T1.5: xtcp fallbackTo stcp works end-to-end and frps/frpc -v output 0.71.1", func() {
		_, sOut, err := f.RunFrps("-v")
		framework.ExpectNoError(err)
		framework.ExpectEqual("0.71.1", strings.TrimSpace(sOut))

		_, cOut, err := f.RunFrpc("-v")
		framework.ExpectNoError(err)
		framework.ExpectEqual("0.71.1", strings.TrimSpace(cOut))

		serverConf := consts.DefaultServerConfig
		stcpBindPort := port.GenName("F8STCPBind")
		xtcpBindPort := port.GenName("F8XTCPFallback")

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "stcp-srv"
		type = "stcp"
		secretKey = "f8-secret"
		localPort = {{ .%s }}

		[[visitors]]
		name = "stcp-vis"
		type = "stcp"
		serverName = "stcp-srv"
		secretKey = "f8-secret"
		bindPort = {{ .%s }}

		[[visitors]]
		name = "xtcp-vis"
		type = "xtcp"
		serverName = "missing-xtcp-srv"
		secretKey = "f8-secret"
		bindPort = {{ .%s }}
		keepTunnelOpen = true
		fallbackTo = "stcp-vis"
		fallbackTimeoutMs = 200
		`, framework.TCPEchoServerPort, stcpBindPort, xtcpBindPort)

		f.RunProcesses(serverConf, []string{clientConf})
		framework.NewRequestExpect(f).
			RequestModify(func(r *request.Request) {
				r.Timeout(2 * time.Second)
			}).
			PortName(xtcpBindPort).
			Ensure()
	})

	// F8 T2.1
	ginkgo.It("T2.1: frps verify and frpc verify reject invalid YAML/JSON syntax and unknown fields in strictConfig mode", func() {
		badFiles := []struct {
			isServer bool
			name     string
			content  string
		}{
			{isServer: true, name: "bad-syntax.yaml", content: "bindPort: [unclosed\n"},
			{isServer: false, name: "bad-syntax.json", content: `{"serverPort": }`},
			{isServer: true, name: "unknown-field.yaml", content: "bindPort: 7000\nunknownServerField: true\n"},
			{isServer: false, name: "unknown-field.yaml", content: "serverPort: 7000\ntransport:\n  quic:\n    unknownQuicOption: true\n"},
			{isServer: false, name: "unknown-field.json", content: `{"serverPort":7000,"unknownClientField":123}`},
		}

		for _, tc := range badFiles {
			p := f.WriteTempFile(tc.name, tc.content)
			var out string
			var err error
			if tc.isServer {
				_, out, err = f.RunFrps("verify", "-c", p)
			} else {
				_, out, err = f.RunFrpc("verify", "-c", p)
			}
			framework.ExpectNoError(err)
			framework.ExpectTrue(!strings.Contains(out, "syntax is ok"), "expected verify rejection for %s, got: %s", tc.name, out)
		}
	})

	// F8 T2.2
	ginkgo.It("T2.2: allowPorts boundary permits in-range port and rejects out-of-range port", func() {
		allowedPort := f.AllocPort()
		disallowedPort := f.AllocPort()
		framework.ExpectNotEqual(allowedPort, disallowedPort)

		bindPort := f.AllocPort()
		fmPlugStartFRPSAndWaitTCP(f, "frps-allowports.toml", fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		detailedErrorsToClient = true
		allowPorts = [{ single = %d }]
		log.level = "trace"
		`, bindPort, allowedPort), bindPort)

		clientProc, _ := fmPlugStartFRPCAndWaitLogs(f, "frpc-allowports.toml", fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		log.level = "trace"

		[[proxies]]
		name = "in-range"
		type = "tcp"
		localPort = %d
		remotePort = %d

		[[proxies]]
		name = "out-of-range"
		type = "tcp"
		localPort = %d
		remotePort = %d
		`, bindPort, f.PortByName(framework.TCPEchoServerPort), allowedPort,
			f.PortByName(framework.TCPEchoServerPort), disallowedPort),
			"[in-range] start proxy success", "port not allowed")
		_ = clientProc

		framework.NewRequestExpect(f).Port(allowedPort).Ensure()
		framework.NewRequestExpect(f).Port(disallowedPort).ExpectError(true).Ensure()
	})

	// F8 T2.3
	ginkgo.It("T2.3: xtcp with unreachable local UDP natHoleStunServer fails cleanly and falls back to stcp", func() {
		deadSTUNPort := f.AllocPort()
		// Briefly bind & close UDP socket to ensure nothing is listening on deadSTUNPort.
		udpProbe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: deadSTUNPort})
		framework.ExpectNoError(err)
		_ = udpProbe.Close()

		serverConf := consts.DefaultServerConfig
		stcpPortName := port.GenName("DeadSTUNSTCP")
		xtcpFallbackName := port.GenName("DeadSTUNXTCPFallback")
		xtcpNoFallbackName := port.GenName("DeadSTUNXTCPFail")

		providerConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "stun-u"
		natHoleStunServer = "127.0.0.1:%d"

		[[proxies]]
		name = "stcp-backup"
		type = "stcp"
		secretKey = "sec123"
		localPort = {{ .%s }}

		[[proxies]]
		name = "xtcp-target"
		type = "xtcp"
		secretKey = "sec123"
		localPort = {{ .%s }}
		`, deadSTUNPort, framework.TCPEchoServerPort, framework.TCPEchoServerPort)

		visitorConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "stun-u"
		natHoleStunServer = "127.0.0.1:%d"

		[[visitors]]
		name = "stcp-backup-vis"
		type = "stcp"
		serverName = "stcp-backup"
		secretKey = "sec123"
		bindPort = {{ .%s }}

		[[visitors]]
		name = "xtcp-fail-vis"
		type = "xtcp"
		serverName = "xtcp-target"
		secretKey = "sec123"
		bindPort = {{ .%s }}

		[[visitors]]
		name = "xtcp-fb-vis"
		type = "xtcp"
		serverName = "xtcp-target"
		secretKey = "sec123"
		bindPort = {{ .%s }}
		fallbackTo = "stcp-backup-vis"
		fallbackTimeoutMs = 200
		`, deadSTUNPort, stcpPortName, xtcpNoFallbackName, xtcpFallbackName)

		_, clients := f.RunProcesses(serverConf, []string{providerConf, visitorConf})

		// Without fallback, STUN failure prevents tunnel establishment cleanly
		framework.NewRequestExpect(f).
			RequestModify(func(r *request.Request) {
				r.Timeout(2 * time.Second)
			}).
			PortName(xtcpNoFallbackName).
			ExpectError(true).
			Ensure()

		// With fallbackTo, traffic succeeds via stcp
		framework.NewRequestExpect(f).
			RequestModify(func(r *request.Request) {
				r.Timeout(2 * time.Second)
			}).
			PortName(xtcpFallbackName).
			Ensure()

		framework.ExpectNoError(clients[1].WaitForOutput("discover error", 1, 5*time.Second))
	})

	// F8 T2.4
	ginkgo.It("T2.4: xtcp succeeds end-to-end over an inline dual-socket RFC 5389 STUN responder", func() {
		primarySTUNPort := f.AllocPort()
		alternateSTUNPort := f.AllocPort()
		stunSrv := fmPlugNewSTUNServer(primarySTUNPort, alternateSTUNPort)
		f.RunServer("", stunSrv)

		serverConf := consts.DefaultServerConfig
		xtcpBindPort := port.GenName("InlineSTUNXTCP")

		providerConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "xtcp-inline-u"
		natHoleStunServer = "127.0.0.1:%d"

		[[proxies]]
		name = "xtcp-echo"
		type = "xtcp"
		secretKey = "xtcp-inline-sec"
		localPort = {{ .%s }}
		`, primarySTUNPort, framework.TCPEchoServerPort)

		visitorConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "xtcp-inline-u"
		natHoleStunServer = "127.0.0.1:%d"

		[[visitors]]
		name = "xtcp-echo-vis"
		type = "xtcp"
		protocol = "kcp"
		serverName = "xtcp-echo"
		secretKey = "xtcp-inline-sec"
		bindPort = {{ .%s }}
		`, primarySTUNPort, xtcpBindPort)

		f.RunProcesses(serverConf, []string{providerConf, visitorConf})

		framework.NewRequestExpect(f).
			PortName(xtcpBindPort).
			EnsureEventually(15*time.Second, 300*time.Millisecond)
	})

	// F8 T2.5
	ginkgo.It("T2.5: YAML metricsServer and webServer addr:port collision is rejected by frps verify", func() {
		collidingPort := f.AllocPort()
		yamlCfg := fmt.Sprintf(`
bindAddr: 127.0.0.1
bindPort: %d
webServer:
  addr: 127.0.0.1
  port: %d
metricsServer:
  addr: 127.0.0.1
  port: %d
`, f.AllocPort(), collidingPort, collidingPort)

		p := f.WriteTempFile("frps-collision.yaml", yamlCfg)
		_, out, err := f.RunFrps("verify", "-c", p)
		framework.ExpectNoError(err)
		framework.ExpectTrue(!strings.Contains(out, "syntax is ok"), "expected collision rejection, got: %s", out)
		framework.ExpectContainSubstring(out, "metricsServer.addr:port conflicts with webServer.addr:port")
	})
})

var _ = ginkgo.Describe("[Feature: ForkMaintenance-CrossFeature]", func() {
	f := framework.NewDefaultFramework()

	// Tier 3 C1
	ginkgo.It("C1: websocket transport + frps webServer auth, v2 proxies API, and /metrics + https2https with trustedCaFile", func() {
		backendTLS, caFile, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "c1-backend.example.com")
		localPort := f.AllocPort()
		fmPlugStartHTTPSBackend(f, localPort, backendTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("c1-ws-https2https"))
		}))

		webPort := f.AllocPort()
		vhostHTTPSPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPSPort = %d
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		webServer.user = %q
		webServer.password = %q
		enablePrometheus = true
		`, vhostHTTPSPort, webPort, fmPlugAdminUser, fmPlugAdminPass)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "websocket"

		[[proxies]]
		name = "c1-hs2hs"
		type = "https"
		customDomains = ["c1.example.com"]
		[proxies.plugin]
		type = "https2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "c1-backend.example.com"
		trustedCaFile = %q
		`, localPort, caFile)

		f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).
			Port(vhostHTTPSPort).
			RequestModify(func(r *request.Request) {
				r.HTTPS().HTTPHost("c1.example.com").TLSConfig(&tls.Config{
					MinVersion:         tls.VersionTLS12,
					ServerName:         "c1.example.com",
					InsecureSkipVerify: true,
				})
			}).
			Ensure(framework.ExpectResponseCode(http.StatusOK), func(resp *request.Response) bool {
				return string(resp.Content) == "c1-ws-https2https"
			})

		// Unauthenticated v2 API rejected
		framework.NewRequestExpect(f).Request(
			framework.NewHTTPRequest().Port(webPort).HTTPPath("/api/v2/proxies"),
		).Ensure(framework.ExpectResponseCode(http.StatusUnauthorized))

		// Authenticated v2 proxies API lists c1-hs2hs
		env := fmPlugWaitV2(webPort, "/api/v2/proxies?type=https", nil, func(e *fmPlugV2Envelope) bool {
			return e.Code == 200 && strings.Contains(string(e.Data), "c1-hs2hs")
		})
		framework.ExpectTrue(env != nil && env.Code == 200)

		// Authenticated /metrics reports 1 client
		gomega.Eventually(func(g gomega.Gomega) {
			code, body, err := fmPlugHTTPDo(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/metrics", webPort), nil, nil, nil, fmPlugAdminUser, fmPlugAdminPass)
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(code).To(gomega.Equal(http.StatusOK))
			g.Expect(string(body)).To(gomega.ContainSubstring("frp_server_client_counts 1"))
		}, 5*time.Second, 100*time.Millisecond).Should(gomega.Succeed())
	})

	// Tier 3 C2
	ginkgo.It("C2: kcp transport + wireProtocol v2 udp and sudp + frpc webServer /api/status and /api/reload", func() {
		bindPort := f.AllocPort()
		adminPort := f.AllocPort()
		udpRemotePort := f.AllocPort()
		sudpBindPort := f.AllocPort()

		fmPlugStartFRPSAndWaitTCP(f, "frps-c2.toml", fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		kcpBindPort = %d
		log.level = "trace"
		`, bindPort, bindPort), bindPort)

		initialClient := fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		user = "c2-user"
		loginFailExit = false
		log.level = "trace"
		transport.protocol = "kcp"
		transport.wireProtocol = "v2"
		webServer.addr = "127.0.0.1"
		webServer.port = %d

		[[proxies]]
		name = "c2-udp"
		type = "udp"
		localPort = %d
		remotePort = %d
		`, bindPort, adminPort, f.PortByName(framework.UDPEchoServerPort), udpRemotePort)

		_, confPath := fmPlugStartFRPCAndWaitLogs(f, "frpc-c2.toml", initialClient, "[c2-udp] start proxy success")
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", adminPort), 5*time.Second))

		framework.NewRequestExpect(f).Protocol("udp").Port(udpRemotePort).EnsureEventually(5*time.Second, 150*time.Millisecond)

		sdk := f.APIClientForFrpc(adminPort)
		st, err := sdk.GetProxyStatus(context.Background(), "c2-udp")
		framework.ExpectNoError(err)
		framework.ExpectEqual("running", st.Status)

		updatedClient := initialClient + fmt.Sprintf(`
		[[proxies]]
		name = "c2-sudp"
		type = "sudp"
		secretKey = "c2-secret"
		localPort = %d

		[[visitors]]
		name = "c2-sudp-vis"
		type = "sudp"
		serverName = "c2-sudp"
		secretKey = "c2-secret"
		bindPort = %d
		`, f.PortByName(framework.UDPEchoServerPort), sudpBindPort)
		framework.ExpectNoError(os.WriteFile(confPath, []byte(updatedClient), 0o600))
		framework.ExpectNoError(sdk.Reload(context.Background(), true))

		gomega.Eventually(func(g gomega.Gomega) {
			st2, err := sdk.GetProxyStatus(context.Background(), "c2-sudp")
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(st2.Status).To(gomega.Equal("running"))
		}, 10*time.Second, 150*time.Millisecond).Should(gomega.Succeed())

		framework.NewRequestExpect(f).Protocol("udp").Port(udpRemotePort).EnsureEventually(5*time.Second, 150*time.Millisecond)
		framework.NewRequestExpect(f).Protocol("udp").Port(sudpBindPort).EnsureEventually(10*time.Second, 200*time.Millisecond)
	})

	// Tier 3 C3
	ginkgo.It("C3: quic transport (enable0Rtt warning once per connector) + http2https (trustedCaFile) + httpPlugins (Login, NewUserConn)", func() {
		backendTLS, caFile, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "c3-backend.example.com")
		localPort := f.AllocPort()
		fmPlugStartHTTPSBackend(f, localPort, backendTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("c3-quic-h2hs"))
		}))

		pluginPort := f.AllocPort()
		var loginSeen, userConnSeen atomic.Bool
		pluginSrv := pluginpkg.NewHTTPPluginServer(pluginPort, func() *plugin.Request {
			return &plugin.Request{Content: new(json.RawMessage)}
		}, func(req *plugin.Request) *plugin.Response {
			raw := *req.Content.(*json.RawMessage)
			switch req.Op {
			case plugin.OpLogin:
				var c plugin.LoginContent
				framework.ExpectNoError(json.Unmarshal(raw, &c))
				if c.Metas["c3"] != "ok" {
					return &plugin.Response{Reject: true, RejectReason: "c3 meta required"}
				}
				loginSeen.Store(true)
			case plugin.OpNewUserConn:
				userConnSeen.Store(true)
			}
			return &plugin.Response{Unchange: true}
		}, nil)
		f.RunServer("", pluginSrv)

		vhostHTTPPort := f.AllocPort()
		tcpRemotePort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		quicBindPort = {{ .%s }}
		vhostHTTPPort = %d

		[[httpPlugins]]
		name = "c3-guard"
		addr = "127.0.0.1:%d"
		path = "/hook"
		ops = ["Login", "NewUserConn"]
		`, consts.PortServerName, vhostHTTPPort, pluginPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "quic"
		transport.quic.enable0Rtt = true
		metadatas.c3 = "ok"

		[[proxies]]
		name = "c3-tcp"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = %d

		[[proxies]]
		name = "c3-h2hs-1"
		type = "http"
		customDomains = ["c3a.example.com"]
		[proxies.plugin]
		type = "http2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "c3-backend.example.com"
		trustedCaFile = %q

		[[proxies]]
		name = "c3-h2hs-2"
		type = "http"
		customDomains = ["c3b.example.com"]
		[proxies.plugin]
		type = "http2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "c3-backend.example.com"
		trustedCaFile = %q
		`, framework.TCPEchoServerPort, tcpRemotePort, localPort, caFile, localPort, caFile)

		_, clients := f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).Port(tcpRemotePort).Ensure()

		for _, domain := range []string{"c3a.example.com", "c3b.example.com"} {
			framework.NewRequestExpect(f).
				Port(vhostHTTPPort).
				RequestModify(func(r *request.Request) {
					r.HTTP().HTTPHost(domain)
				}).
				Ensure(framework.ExpectResponseCode(http.StatusOK), func(resp *request.Response) bool {
					return string(resp.Content) == "c3-quic-h2hs"
				})
		}

		framework.ExpectTrue(loginSeen.Load())
		framework.ExpectTrue(userConnSeen.Load())
		// enable0Rtt startup warning logged once per connector even with multiple proxies
		framework.ExpectEqual(
			fmNetCountEnable0RttWarnings(clients[0].Output()),
			1,
			"expected once-per-connector enable0Rtt warning in frpc output: %s",
			clients[0].Output(),
		)
	})

	// Tier 3 C4
	ginkgo.It("C4: kcp transport + tcpmuxHTTPConnectPort (httpUser/httpPassword) + frps /api/v2/clients", func() {
		tcpmuxPort := f.AllocPort()
		webPort := f.AllocPort()

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		kcpBindPort = {{ .%s }}
		tcpmuxHTTPConnectPort = %d
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		webServer.user = %q
		webServer.password = %q
		`, consts.PortServerName, tcpmuxPort, webPort, fmPlugAdminUser, fmPlugAdminPass)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		clientID = "c4-kcp-tcpmux"
		transport.protocol = "kcp"

		[[proxies]]
		name = "c4-mux"
		type = "tcpmux"
		multiplexer = "httpconnect"
		localPort = {{ .%s }}
		customDomains = ["c4mux.example.com"]
		httpUser = "muxu"
		httpPassword = "muxp"
		`, framework.TCPEchoServerPort)

		f.RunProcesses(serverConf, []string{clientConf})

		// Bad proxy auth rejected
		framework.NewRequestExpect(f).
			RequestModify(func(r *request.Request) {
				r.Addr("c4mux.example.com").Proxy(fmt.Sprintf("http://muxu:wrong@127.0.0.1:%d", tcpmuxPort))
			}).
			ExpectError(true).
			Ensure()

		// Valid proxy auth succeeds
		framework.NewRequestExpect(f).
			RequestModify(func(r *request.Request) {
				r.Addr("c4mux.example.com").Proxy(fmt.Sprintf("http://muxu:muxp@127.0.0.1:%d", tcpmuxPort))
			}).
			Ensure()

		env := fmPlugWaitV2(webPort, "/api/v2/clients?clientID=c4-kcp-tcpmux&status=online", nil, func(e *fmPlugV2Envelope) bool {
			return e.Code == 200 && strings.Contains(string(e.Data), "c4-kcp-tcpmux")
		})
		framework.ExpectTrue(env != nil && env.Code == 200)
	})

	// Tier 3 C5
	ginkgo.It("C5: port-shared vhostHTTPSPort == bindPort (disableCustomTLSFirstByte=false) + websocket + https2https (trustedCaFile)", func() {
		backendTLS, caFile, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "c5-backend.example.com")
		localPort := f.AllocPort()
		fmPlugStartHTTPSBackend(f, localPort, backendTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("c5-shared-port-ok"))
		}))

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPSPort = {{ .%s }}
		`, consts.PortServerName)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "websocket"
		transport.tls.enable = true
		transport.tls.disableCustomTLSFirstByte = false

		[[proxies]]
		name = "c5-hs2hs"
		type = "https"
		customDomains = ["c5.example.com"]
		[proxies.plugin]
		type = "https2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "c5-backend.example.com"
		trustedCaFile = %q
		`, localPort, caFile)

		f.RunProcesses(serverConf, []string{clientConf})

		sharedPort := f.PortByName(consts.PortServerName)
		framework.NewRequestExpect(f).
			Port(sharedPort).
			RequestModify(func(r *request.Request) {
				r.HTTPS().HTTPHost("c5.example.com").TLSConfig(&tls.Config{
					MinVersion:         tls.VersionTLS12,
					ServerName:         "c5.example.com",
					InsecureSkipVerify: true,
				})
			}).
			Ensure(framework.ExpectResponseCode(http.StatusOK), func(resp *request.Response) bool {
				return string(resp.Content) == "c5-shared-port-ok"
			})
	})

	// Tier 3 C6
	ginkgo.It("C6: two-phase server plugin (NewProxy/NewProxyResult/CloseProxy) + frpc store CRUD + POST /api/v2/system/prune", func() {
		pluginPort := f.AllocPort()
		var newProxySeen, resultSeen, closeSeen atomic.Bool

		pluginSrv := pluginpkg.NewHTTPPluginServer(pluginPort, func() *plugin.Request {
			return &plugin.Request{Content: new(json.RawMessage)}
		}, func(req *plugin.Request) *plugin.Response {
			switch req.Op {
			case plugin.OpNewProxy:
				newProxySeen.Store(true)
			case plugin.OpNewProxyResult:
				resultSeen.Store(true)
			case plugin.OpCloseProxy:
				closeSeen.Store(true)
			}
			return &plugin.Response{Unchange: true}
		}, nil)
		f.RunServer("", pluginSrv)

		frpsWebPort := f.AllocPort()
		frpcAdminPort := f.AllocPort()
		remotePort := f.AllocPort()

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		webServer.user = %q
		webServer.password = %q

		[[httpPlugins]]
		name = "c6-lifecycle"
		addr = "127.0.0.1:%d"
		path = "/hook"
		ops = ["NewProxy", "NewProxyResult", "CloseProxy"]
		`, frpsWebPort, fmPlugAdminUser, fmPlugAdminPass, pluginPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		webServer.addr = "127.0.0.1"
		webServer.port = %d

		[store]
		path = "%s/c6-store.json"
		`, frpcAdminPort, f.TempDirectory)

		f.RunProcesses(serverConf, []string{clientConf})
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", frpcAdminPort), 5*time.Second))

		// Create store proxy
		proxyBody, _ := json.Marshal(map[string]any{
			"name": "c6-store-tcp",
			"type": "tcp",
			"tcp": map[string]any{
				"localIP":    "127.0.0.1",
				"localPort":  f.PortByName(framework.TCPEchoServerPort),
				"remotePort": remotePort,
			},
		})
		code, _, err := fmPlugHTTPDo(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/api/store/proxies", frpcAdminPort),
			map[string]string{"Content-Type": "application/json"}, proxyBody, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(http.StatusOK, code)

		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", remotePort), 5*time.Second))
		framework.NewRequestExpect(f).Port(remotePort).Ensure()
		framework.ExpectTrue(newProxySeen.Load())
		framework.ExpectTrue(resultSeen.Load())

		// Delete store proxy -> CloseProxy fires -> offline proxy appears -> prune clears it
		code, _, err = fmPlugHTTPDo(http.MethodDelete, fmt.Sprintf("http://127.0.0.1:%d/api/store/proxies/c6-store-tcp", frpcAdminPort),
			nil, nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(http.StatusOK, code)

		gomega.Eventually(closeSeen.Load, 5*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())
		framework.ExpectNoError(framework.WaitForTCPUnreachable(fmt.Sprintf("127.0.0.1:%d", remotePort), 100*time.Millisecond, 5*time.Second))

		// Wait for frps stats collector to record proxy as offline, then prune
		env := fmPlugWaitV2(frpsWebPort, "/api/v2/proxies?status=offline", nil, func(e *fmPlugV2Envelope) bool {
			return e.Code == 200 && strings.Contains(string(e.Data), "c6-store-tcp")
		})
		framework.ExpectTrue(env != nil && env.Code == 200)

		pruneCode, pruneBody, err := fmPlugHTTPDo(http.MethodPost,
			fmt.Sprintf("http://127.0.0.1:%d/api/v2/system/prune?type=offline_proxies", frpsWebPort),
			nil, nil, nil, fmPlugAdminUser, fmPlugAdminPass)
		framework.ExpectNoError(err)
		framework.ExpectEqual(http.StatusOK, pruneCode)
		var pruneEnv fmPlugV2Envelope
		framework.ExpectNoError(json.Unmarshal(pruneBody, &pruneEnv))
		var pruneData struct {
			Cleared int `json:"cleared"`
		}
		framework.ExpectNoError(json.Unmarshal(pruneEnv.Data, &pruneData))
		framework.ExpectTrue(pruneData.Cleared >= 1)
	})

	// Tier 3 C7
	ginkgo.It("C7: complex YAML config + webServer.tls + frpc CSRF-checked POST /api/reload (Origin loopback) + wireProtocol v2 sudp", func() {
		_, _, dashCAPool, dashCert, dashKey, _, _ := fmPlugNewTLSBackendCert(f, "127.0.0.1")
		dashCrtPath := f.WriteTempFile("c7-dash.crt", string(dashCert))
		dashKeyPath := f.WriteTempFile("c7-dash.key", string(dashKey))
		clientTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: dashCAPool}

		bindPort := f.AllocPort()
		frpsWebPort := f.AllocPort()
		frpcWebPort := f.AllocPort()
		sudpBindPort := f.AllocPort()

		serverYAML := fmt.Sprintf(`
bindAddr: 127.0.0.1
bindPort: %d
log:
  level: trace
webServer:
  addr: 127.0.0.1
  port: %d
  user: %s
  password: %s
  tls:
    certFile: %q
    keyFile: %q
`, bindPort, frpsWebPort, fmPlugAdminUser, fmPlugAdminPass, dashCrtPath, dashKeyPath)

		fmPlugStartFRPSAndWaitTCP(f, "frps-c7.yaml", serverYAML, bindPort, frpsWebPort)

		clientYAML := fmt.Sprintf(`
serverAddr: 127.0.0.1
serverPort: %d
user: c7-user
loginFailExit: false
log:
  level: trace
transport:
  wireProtocol: v2
webServer:
  addr: 127.0.0.1
  port: %d
  tls:
    certFile: %q
    keyFile: %q
proxies:
  - name: c7-sudp
    type: sudp
    secretKey: c7-sec
    localPort: %d
visitors:
  - name: c7-sudp-vis
    type: sudp
    serverName: c7-sudp
    secretKey: c7-sec
    bindPort: %d
`, bindPort, frpcWebPort, dashCrtPath, dashKeyPath, f.PortByName(framework.UDPEchoServerPort), sudpBindPort)

		fmPlugStartFRPCAndWaitLogs(f, "frpc-c7.yaml", clientYAML, "[c7-sudp] start proxy success")
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", frpcWebPort), 5*time.Second))

		// HTTPS frpc /api/status works
		code, statusBody, err := fmPlugHTTPDo(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/api/status", frpcWebPort),
			nil, nil, clientTLS, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(http.StatusOK, code)
		framework.ExpectContainSubstring(string(statusBody), "c7-sudp")

		// CSRF blocks cross-origin Origin
		code, _, err = fmPlugHTTPDo(http.MethodPost, fmt.Sprintf("https://127.0.0.1:%d/api/reload", frpcWebPort),
			map[string]string{"Origin": "http://evil.com"}, nil, clientTLS, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(http.StatusForbidden, code)

		// CSRF allows loopback Origin matching port
		code, _, err = fmPlugHTTPDo(http.MethodPost, fmt.Sprintf("https://127.0.0.1:%d/api/reload", frpcWebPort),
			map[string]string{"Origin": fmt.Sprintf("https://127.0.0.1:%d", frpcWebPort)}, nil, clientTLS, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(http.StatusOK, code)

		// Verify frps HTTPS v2 API + v2 sudp traffic
		env := fmPlugWaitV2(frpsWebPort, "/api/v2/proxies?type=sudp", clientTLS, func(e *fmPlugV2Envelope) bool {
			return e.Code == 200 && strings.Contains(string(e.Data), "c7-sudp")
		})
		framework.ExpectTrue(env != nil && env.Code == 200)
		framework.NewRequestExpect(f).Protocol("udp").Port(sudpBindPort).EnsureEventually(10*time.Second, 200*time.Millisecond)
	})

	// Tier 3 C8
	ginkgo.It("C8: quic transport (enable0Rtt=true, quicDatagrams=true) + udpPacketSize=4096 + metricsServer", func() {
		rawEchoPort := fmNetStartRawUDPEcho("127.0.0.1:0", 8192)
		metricsPort := f.AllocPort()
		udpRemotePort := f.AllocPort()

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		quicBindPort = {{ .%s }}
		transport.quic.enableDatagrams = true
		udpPacketSize = 4096
		metricsServer.addr = "127.0.0.1"
		metricsServer.port = %d
		metricsServer.user = "prom"
		metricsServer.password = "prom-sec"
		`, consts.PortServerName, metricsPort)

		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "quic"
		transport.quic.enable0Rtt = true
		transport.quic.enableDatagrams = true
		udpPacketSize = 4096

		[[proxies]]
		name = "c8-udp"
		type = "udp"
		localPort = %d
		remotePort = %d
		quicDatagrams = true
		`, rawEchoPort, udpRemotePort)

		serverProc, clients := f.RunProcesses(serverConf, []string{clientConf})
		framework.ExpectNoError(serverProc.WaitForOutput("udp proxy relaying via quic datagrams", 1, 10*time.Second))
		framework.ExpectNoError(clients[0].WaitForOutput("udp proxy relaying via quic datagrams", 1, 10*time.Second))

		targetAddr := fmt.Sprintf("127.0.0.1:%d", udpRemotePort)
		// Small datagram succeeds
		gomega.Eventually(func(g gomega.Gomega) {
			out, err := fmNetRawUDPRoundTrip(targetAddr, []byte(consts.TestString), 4096, 2*time.Second)
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(string(out)).To(gomega.Equal(consts.TestString))
		}, 10*time.Second, 200*time.Millisecond).Should(gomega.Succeed())

		// 3000-byte payload (> 1180 DatagramFrameBudget, < 4096 udpPacketSize) falls back to stream without truncation
		bigPayload := []byte(strings.Repeat("Q", 3000))
		gomega.Eventually(func(g gomega.Gomega) {
			out, err := fmNetRawUDPRoundTrip(targetAddr, bigPayload, 8192, 2*time.Second)
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(out).To(gomega.Equal(bigPayload))
		}, 10*time.Second, 200*time.Millisecond).Should(gomega.Succeed())

		// metricsServer reports client count
		gomega.Eventually(func(g gomega.Gomega) {
			code, body, err := fmPlugHTTPDo(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/metrics", metricsPort), nil, nil, nil, "prom", "prom-sec")
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(code).To(gomega.Equal(http.StatusOK))
			g.Expect(string(body)).To(gomega.ContainSubstring("frp_server_client_counts 1"))
		}, 5*time.Second, 100*time.Millisecond).Should(gomega.Succeed())

		framework.ExpectEqual(
			fmNetCountEnable0RttWarnings(clients[0].Output()),
			1,
			"expected once-per-connector enable0Rtt warning in frpc output: %s",
			clients[0].Output(),
		)
	})
})

var _ = ginkgo.Describe("[Feature: ForkMaintenance-RealWorldScenarios]", func() {
	f := framework.NewDefaultFramework()

	// Tier 4 S1
	ginkgo.It(
		"S1: Production Microservice Gateway "+
			"(TLS, webServer Auth, metrics, v2 API, httpPlugins, vhostHTTPS, tcpmux, quic 0-RTT, websocket, https2https/http2https)",
		func() {
			// CA + server cert for frps TLS (127.0.0.1) + backend cert (svc.internal.local)
			_, frpsCAFile, _, frpsCert, frpsKey, caCertPEM, caKeyPEM := fmPlugNewTLSBackendCert(f, "127.0.0.1")
			frpsCrtPath := f.WriteTempFile("s1-frps.crt", string(frpsCert))
			frpsKeyPath := f.WriteTempFile("s1-frps.key", string(frpsKey))

			svcArtifacts, err := fmPlugGenerateCert("svc.internal.local", caKeyPEM, caCertPEM)
			framework.ExpectNoError(err)
			svcPair, err := tls.X509KeyPair(svcArtifacts.Cert, svcArtifacts.Key)
			framework.ExpectNoError(err)
			svcTLS := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{svcPair}}

			svcPort := f.AllocPort()
			fmPlugStartHTTPSBackend(f, svcPort, svcTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, "gw:%s:%s", r.Host, r.Header.Get("X-Gateway"))
			}))

			pluginPort := f.AllocPort()
			var loginHits, newProxyHits, userConnHits atomic.Int32
			pluginSrv := pluginpkg.NewHTTPPluginServer(pluginPort, func() *plugin.Request {
				return &plugin.Request{Content: new(json.RawMessage)}
			}, func(req *plugin.Request) *plugin.Response {
				switch req.Op {
				case plugin.OpLogin:
					loginHits.Add(1)
				case plugin.OpNewProxy:
					newProxyHits.Add(1)
				case plugin.OpNewUserConn:
					userConnHits.Add(1)
				}
				return &plugin.Response{Unchange: true}
			}, nil)
			f.RunServer("", pluginSrv)

			webPort := f.AllocPort()
			vhostHTTPPort := f.AllocPort()
			vhostHTTPSPort := f.AllocPort()
			tcpmuxPort := f.AllocPort()

			serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		quicBindPort = {{ .%s }}
		vhostHTTPPort = %d
		vhostHTTPSPort = %d
		tcpmuxHTTPConnectPort = %d
		transport.tls.force = true
		transport.tls.certFile = %q
		transport.tls.keyFile = %q
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		webServer.user = %q
		webServer.password = %q
		enablePrometheus = true

		[[httpPlugins]]
		name = "gw-audit"
		addr = "127.0.0.1:%d"
		path = "/audit"
		ops = ["Login", "NewProxy", "NewProxyResult", "CloseProxy", "NewUserConn"]
		`, consts.PortServerName, vhostHTTPPort, vhostHTTPSPort, tcpmuxPort, frpsCrtPath, frpsKeyPath,
				webPort, fmPlugAdminUser, fmPlugAdminPass, pluginPort)

			quicClientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		clientID = "s1-quic-gw"
		transport.protocol = "quic"
		transport.quic.enable0Rtt = true
		transport.tls.trustedCaFile = %q
		transport.tls.serverName = "127.0.0.1"

		[[proxies]]
		name = "s1-h2hs"
		type = "http"
		customDomains = ["api.gw.local"]
		[proxies.plugin]
		type = "http2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "svc.internal.local"
		trustedCaFile = %q
		requestHeaders.set.x-gateway = "quic-h2hs"
		`, frpsCAFile, svcPort, frpsCAFile)

			wsClientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		clientID = "s1-ws-gw"
		transport.protocol = "websocket"
		transport.tls.enable = true
		transport.tls.trustedCaFile = %q
		transport.tls.serverName = "127.0.0.1"

		[[proxies]]
		name = "s1-hs2hs"
		type = "https"
		customDomains = ["tls.gw.local"]
		[proxies.plugin]
		type = "https2https"
		localAddr = "127.0.0.1:%d"
		hostHeaderRewrite = "svc.internal.local"
		trustedCaFile = %q
		requestHeaders.set.x-gateway = "ws-hs2hs"

		[[proxies]]
		name = "s1-tcpmux"
		type = "tcpmux"
		multiplexer = "httpconnect"
		localPort = {{ .%s }}
		customDomains = ["mux.gw.local"]
		httpUser = "gw"
		httpPassword = "pw"
		`, frpsCAFile, svcPort, frpsCAFile, framework.TCPEchoServerPort)

			_, clients := f.RunProcesses(serverConf, []string{quicClientConf, wsClientConf})

			framework.NewRequestExpect(f).Port(vhostHTTPPort).RequestModify(func(r *request.Request) {
				r.HTTP().HTTPHost("api.gw.local")
			}).Ensure(framework.ExpectResponseCode(http.StatusOK), func(resp *request.Response) bool {
				return string(resp.Content) == "gw:svc.internal.local:quic-h2hs"
			})

			framework.NewRequestExpect(f).Port(vhostHTTPSPort).RequestModify(func(r *request.Request) {
				r.HTTPS().HTTPHost("tls.gw.local").TLSConfig(&tls.Config{
					MinVersion:         tls.VersionTLS12,
					ServerName:         "tls.gw.local",
					InsecureSkipVerify: true,
				})
			}).Ensure(framework.ExpectResponseCode(http.StatusOK), func(resp *request.Response) bool {
				return string(resp.Content) == "gw:svc.internal.local:ws-hs2hs"
			})

			framework.NewRequestExpect(f).RequestModify(func(r *request.Request) {
				r.Addr("mux.gw.local").Proxy(fmt.Sprintf("http://gw:pw@127.0.0.1:%d", tcpmuxPort))
			}).Ensure()

			env := fmPlugWaitV2(webPort, "/api/v2/system/info", nil, func(e *fmPlugV2Envelope) bool {
				return e.Code == 200 && strings.Contains(string(e.Data), `"clientCounts":2`)
			})
			framework.ExpectTrue(env != nil && env.Code == 200)

			code, metricsBody, err := fmPlugHTTPDo(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/metrics", webPort), nil, nil, nil, fmPlugAdminUser, fmPlugAdminPass)
			framework.ExpectNoError(err)
			framework.ExpectEqual(http.StatusOK, code)
			framework.ExpectContainSubstring(string(metricsBody), "frp_server_client_counts 2")

			framework.ExpectTrue(loginHits.Load() >= 2)
			framework.ExpectTrue(newProxyHits.Load() >= 3)
			framework.ExpectTrue(userConnHits.Load() >= 1)
			framework.ExpectEqual(
				fmNetCountEnable0RttWarnings(clients[0].Output()),
				1,
				"expected once-per-connector enable0Rtt warning in frpc output: %s",
				clients[0].Output(),
			)
		})

	// Tier 4 S2
	ginkgo.It(
		"S2: High-Throughput Mixed-Transport Relay and Hot Reload "+
			"(kcp + wire v2 udp/sudp with udpPacketSize=4096 + frpc PUT /api/config and reload)",
		func() {
			rawEchoPort := fmNetStartRawUDPEcho("127.0.0.1:0", 8192)
			bindPort := f.AllocPort()
			adminPort := f.AllocPort()
			udpRemotePort := f.AllocPort()
			sudpBindPort := f.AllocPort()

			fmPlugStartFRPSAndWaitTCP(f, "frps-s2.toml", fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		kcpBindPort = %d
		udpPacketSize = 4096
		log.level = "trace"
		`, bindPort, bindPort), bindPort)

			baseCfg := fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		user = "s2-relay"
		loginFailExit = false
		log.level = "trace"
		transport.protocol = "kcp"
		transport.wireProtocol = "v2"
		udpPacketSize = 4096
		webServer.addr = "127.0.0.1"
		webServer.port = %d

		[[proxies]]
		name = "s2-udp"
		type = "udp"
		localPort = %d
		remotePort = %d
		`, bindPort, adminPort, rawEchoPort, udpRemotePort)

			fmPlugStartFRPCAndWaitLogs(f, "frpc-s2.toml", baseCfg, "[s2-udp] start proxy success")
			framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", adminPort), 5*time.Second))

			// Verify 3072-byte UDP packet passes untruncated over KCP + v2
			largeUDP := []byte(strings.Repeat("M", 3072))
			gomega.Eventually(func(g gomega.Gomega) {
				out, rtErr := fmNetRawUDPRoundTrip(fmt.Sprintf("127.0.0.1:%d", udpRemotePort), largeUDP, 8192, 2*time.Second)
				g.Expect(rtErr).NotTo(gomega.HaveOccurred())
				g.Expect(out).To(gomega.Equal(largeUDP))
			}, 10*time.Second, 200*time.Millisecond).Should(gomega.Succeed())

			// Read current config via GET /api/config, append sudp proxy+visitor via PUT /api/config, then POST /api/reload
			code, origBody, err := fmPlugHTTPDo(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/api/config", adminPort), nil, nil, nil, "", "")
			framework.ExpectNoError(err)
			framework.ExpectEqual(http.StatusOK, code)
			framework.ExpectContainSubstring(string(origBody), "s2-udp")

			newCfg := string(origBody) + fmt.Sprintf(`
		[[proxies]]
		name = "s2-sudp"
		type = "sudp"
		secretKey = "s2-sec"
		localPort = %d

		[[visitors]]
		name = "s2-sudp-vis"
		type = "sudp"
		serverName = "s2-sudp"
		secretKey = "s2-sec"
		bindPort = %d
		`, rawEchoPort, sudpBindPort)

			code, _, err = fmPlugHTTPDo(http.MethodPut, fmt.Sprintf("http://127.0.0.1:%d/api/config", adminPort),
				nil, []byte(newCfg), nil, "", "")
			framework.ExpectNoError(err)
			framework.ExpectEqual(http.StatusOK, code)

			code, _, err = fmPlugHTTPDo(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/api/reload?strictConfig=true", adminPort),
				nil, nil, nil, "", "")
			framework.ExpectNoError(err)
			framework.ExpectEqual(http.StatusOK, code)

			sdk := f.APIClientForFrpc(adminPort)
			gomega.Eventually(func(g gomega.Gomega) {
				st, err := sdk.GetProxyStatus(context.Background(), "s2-sudp")
				g.Expect(err).NotTo(gomega.HaveOccurred())
				g.Expect(st.Status).To(gomega.Equal("running"))
			}, 10*time.Second, 150*time.Millisecond).Should(gomega.Succeed())

			gomega.Eventually(func(g gomega.Gomega) {
				out, rtErr := fmNetRawUDPRoundTrip(fmt.Sprintf("127.0.0.1:%d", sudpBindPort), largeUDP, 8192, 2*time.Second)
				g.Expect(rtErr).NotTo(gomega.HaveOccurred())
				g.Expect(out).To(gomega.Equal(largeUDP))
			}, 10*time.Second, 200*time.Millisecond).Should(gomega.Succeed())
		})

	// Tier 4 S3
	ginkgo.It(
		"S3: Zero-Trust Multi-Tenant Admission and Rollback "+
			"(tenant A mutated remote_port, tenant B NewProxyResult rollback + CloseProxy, v2 clients and prune)",
		func() {
			pluginPort := f.AllocPort()
			tenantAPort := f.AllocPort()
			tenantBPort := f.AllocPort()

			var mu sync.Mutex
			var tenantBResultAttempt, tenantBCloseAttempt string

			pluginSrv := pluginpkg.NewHTTPPluginServer(pluginPort, func() *plugin.Request {
				return &plugin.Request{Content: new(json.RawMessage)}
			}, func(req *plugin.Request) *plugin.Response {
				raw := *req.Content.(*json.RawMessage)
				switch req.Op {
				case plugin.OpLogin:
					var c plugin.LoginContent
					framework.ExpectNoError(json.Unmarshal(raw, &c))
					if c.User != "tenant-a" && c.User != "tenant-b" {
						return &plugin.Response{Reject: true, RejectReason: "unknown tenant"}
					}
					return &plugin.Response{Unchange: true}
				case plugin.OpNewProxy:
					var c plugin.NewProxyContent
					framework.ExpectNoError(json.Unmarshal(raw, &c))
					if c.User.User == "tenant-a" {
						c.RemotePort = tenantAPort
						return &plugin.Response{Unchange: false, Content: &c}
					}
					return &plugin.Response{Unchange: true}
				case plugin.OpNewProxyResult:
					var c plugin.NewProxyResultContent
					framework.ExpectNoError(json.Unmarshal(raw, &c))
					if c.User.User == "tenant-b" {
						mu.Lock()
						tenantBResultAttempt = c.AttemptID
						mu.Unlock()
						return &plugin.Response{Reject: true, RejectReason: "tenant-b quota exceeded"}
					}
					return &plugin.Response{Unchange: true}
				case plugin.OpCloseProxy:
					var c plugin.CloseProxyContent
					framework.ExpectNoError(json.Unmarshal(raw, &c))
					if c.User.User == "tenant-b" {
						mu.Lock()
						tenantBCloseAttempt = c.AttemptID
						mu.Unlock()
					}
					return &plugin.Response{Unchange: true}
				default:
					return &plugin.Response{Unchange: true}
				}
			}, nil)
			f.RunServer("", pluginSrv)

			bindPort := f.AllocPort()
			webPort := f.AllocPort()
			fmPlugStartFRPSAndWaitTCP(f, "frps-s3.toml", fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		detailedErrorsToClient = true
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		webServer.user = %q
		webServer.password = %q

		[[httpPlugins]]
		name = "zero-trust"
		addr = "127.0.0.1:%d"
		path = "/zt"
		ops = ["Login", "NewProxy", "NewProxyResult", "CloseProxy"]
		`, bindPort, webPort, fmPlugAdminUser, fmPlugAdminPass, pluginPort), bindPort, webPort)

			fmPlugStartFRPCAndWaitLogs(f, "frpc-s3-a.toml", fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		user = "tenant-a"
		clientID = "cid-a"
		loginFailExit = false

		[[proxies]]
		name = "a-svc"
		type = "tcp"
		localPort = %d
		remotePort = 0
		`, bindPort, f.PortByName(framework.TCPEchoServerPort)), "[a-svc] start proxy success")

			fmPlugStartFRPCAndWaitLogs(f, "frpc-s3-b.toml", fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		user = "tenant-b"
		clientID = "cid-b"
		loginFailExit = false

		[[proxies]]
		name = "b-svc"
		type = "tcp"
		localPort = %d
		remotePort = %d
		`, bindPort, f.PortByName(framework.TCPEchoServerPort), tenantBPort), "tenant-b quota exceeded")

			framework.NewRequestExpect(f).Port(tenantAPort).Ensure()
			framework.NewRequestExpect(f).Port(tenantBPort).ExpectError(true).Ensure()

			gomega.Eventually(func(g gomega.Gomega) {
				mu.Lock()
				defer mu.Unlock()
				g.Expect(tenantBResultAttempt).To(gomega.HaveLen(32))
				g.Expect(tenantBCloseAttempt).To(gomega.Equal(tenantBResultAttempt))
			}, 10*time.Second, 50*time.Millisecond).Should(gomega.Succeed())

			env := fmPlugWaitV2(webPort, "/api/v2/clients?status=online", nil, func(e *fmPlugV2Envelope) bool {
				return e.Code == 200 && strings.Contains(string(e.Data), "cid-a") && strings.Contains(string(e.Data), "cid-b")
			})
			framework.ExpectTrue(env != nil && env.Code == 200)

			pruneCode, pruneBody, err := fmPlugHTTPDo(http.MethodPost,
				fmt.Sprintf("http://127.0.0.1:%d/api/v2/system/prune?type=offline_proxies", webPort),
				nil, nil, nil, fmPlugAdminUser, fmPlugAdminPass)
			framework.ExpectNoError(err)
			framework.ExpectEqual(http.StatusOK, pruneCode)
			framework.ExpectContainSubstring(string(pruneBody), `"msg":"success"`)
		})

	// Tier 4 S4
	ginkgo.It("S4: Resilient Edge Failover and Reconnect (kcp and websocket with loginFailExit=false survive frps stop and restart on same ports)", func() {
		bindPort := f.AllocPort()
		kcpRemotePort := f.AllocPort()
		wsUDPRemotePort := f.AllocPort()
		vhostHTTPSPort := f.AllocPort()

		serverConf := fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		kcpBindPort = %d
		vhostHTTPSPort = %d
		log.level = "trace"
		`, bindPort, bindPort, vhostHTTPSPort)
		serverConfPath := f.WriteTempFile("frps-s4.toml", serverConf)

		serverProc, _, err := f.StartFrps("-c", serverConfPath)
		framework.ExpectNoError(err)
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second))

		kcpClientProc, _ := fmPlugStartFRPCAndWaitLogs(f, "frpc-s4-kcp.toml", fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		log.level = "trace"
		transport.protocol = "kcp"
		transport.tcpMuxKeepaliveInterval = 1

		[[proxies]]
		name = "s4-kcp-tcp"
		type = "tcp"
		localPort = %d
		remotePort = %d
		`, bindPort, f.PortByName(framework.TCPEchoServerPort), kcpRemotePort), "[s4-kcp-tcp] start proxy success")

		wsClientProc, _ := fmPlugStartFRPCAndWaitLogs(f, "frpc-s4-ws.toml", fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		log.level = "trace"
		transport.protocol = "websocket"
		transport.wireProtocol = "v2"

		[[proxies]]
		name = "s4-ws-udp"
		type = "udp"
		localPort = %d
		remotePort = %d
		`, bindPort, f.PortByName(framework.UDPEchoServerPort), wsUDPRemotePort), "[s4-ws-udp] start proxy success")

		framework.NewRequestExpect(f).Port(kcpRemotePort).Ensure()
		framework.NewRequestExpect(f).Protocol("udp").Port(wsUDPRemotePort).EnsureEventually(5*time.Second, 150*time.Millisecond)

		// Stop frps cleanly and verify listeners released
		_ = serverProc.Stop()
		select {
		case <-serverProc.Done():
		case <-time.After(5 * time.Second):
			framework.Failf("frps did not stop")
		}
		framework.ExpectNoError(framework.WaitForTCPUnreachable(fmt.Sprintf("127.0.0.1:%d", bindPort), 50*time.Millisecond, 5*time.Second))
		framework.ExpectNoError(framework.WaitForTCPUnreachable(fmt.Sprintf("127.0.0.1:%d", vhostHTTPSPort), 50*time.Millisecond, 5*time.Second))

		// Restart frps on the same ports
		serverProc2, _, err := f.StartFrps("-c", serverConfPath)
		framework.ExpectNoError(err)
		defer func() { _ = serverProc2 }()
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second))

		// Both clients reconnect automatically and resume traffic
		framework.ExpectNoError(kcpClientProc.WaitForOutput("login to server success", 2, 25*time.Second))
		framework.ExpectNoError(wsClientProc.WaitForOutput("login to server success", 2, 25*time.Second))

		framework.NewRequestExpect(f).Port(kcpRemotePort).EnsureEventually(15*time.Second, 200*time.Millisecond)
		framework.NewRequestExpect(f).Protocol("udp").Port(wsUDPRemotePort).EnsureEventually(15*time.Second, 200*time.Millisecond)
	})

	// Tier 4 S5
	ginkgo.It(
		"S5: YAML-Configured Edge Node with Dynamic Store and Audit "+
			"(YAML frps+frpc, store.path, webServer.tls, dynamic http2https trustedCaFile CRUD, traffic audit)",
		func() {
			backendTLS, backendCAFile, _, _, _, _, _ := fmPlugNewTLSBackendCert(f, "edge-svc.example.com")
			localPort := f.AllocPort()
			fmPlugStartHTTPSBackend(f, localPort, backendTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("edge-store-ok"))
			}))

			_, _, dashCAPool, dashCert, dashKey, _, _ := fmPlugNewTLSBackendCert(f, "127.0.0.1")
			dashCrtPath := f.WriteTempFile("s5-dash.crt", string(dashCert))
			dashKeyPath := f.WriteTempFile("s5-dash.key", string(dashKey))
			dashTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: dashCAPool}

			bindPort := f.AllocPort()
			vhostHTTPPort := f.AllocPort()
			frpsWebPort := f.AllocPort()
			frpcWebPort := f.AllocPort()

			serverYAML := fmt.Sprintf(`
bindAddr: 127.0.0.1
bindPort: %d
vhostHTTPPort: %d
log:
  level: trace
webServer:
  addr: 127.0.0.1
  port: %d
  user: %s
  password: %s
  tls:
    certFile: %q
    keyFile: %q
`, bindPort, vhostHTTPPort, frpsWebPort, fmPlugAdminUser, fmPlugAdminPass, dashCrtPath, dashKeyPath)
			fmPlugStartFRPSAndWaitTCP(f, "frps-s5.yaml", serverYAML, bindPort, vhostHTTPPort, frpsWebPort)

			storePath := filepath.Join(f.TempDirectory, "s5-store.json")
			clientYAML := fmt.Sprintf(`
serverAddr: 127.0.0.1
serverPort: %d
loginFailExit: false
log:
  level: trace
webServer:
  addr: 127.0.0.1
  port: %d
  tls:
    certFile: %q
    keyFile: %q
store:
  path: %q
`, bindPort, frpcWebPort, dashCrtPath, dashKeyPath, storePath)
			fmPlugStartFRPCAndWaitLogs(f, "frpc-s5.yaml", clientYAML, "login to server success")
			framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", frpcWebPort), 5*time.Second))

			// Dynamically create http2https proxy with trustedCaFile via frpc HTTPS /api/store/proxies
			proxyBody, err := json.Marshal(map[string]any{
				"name": "edge-h2hs",
				"type": "http",
				"http": map[string]any{
					"customDomains": []string{"edge.example.com"},
					"plugin": map[string]any{
						"type":              "http2https",
						"localAddr":         fmt.Sprintf("127.0.0.1:%d", localPort),
						"hostHeaderRewrite": "edge-svc.example.com",
						"trustedCaFile":     backendCAFile,
					},
				},
			})
			framework.ExpectNoError(err)

			code, _, err := fmPlugHTTPDo(http.MethodPost, fmt.Sprintf("https://127.0.0.1:%d/api/store/proxies", frpcWebPort),
				map[string]string{"Content-Type": "application/json"}, proxyBody, dashTLS, "", "")
			framework.ExpectNoError(err)
			framework.ExpectEqual(http.StatusOK, code)

			framework.NewRequestExpect(f).
				Port(vhostHTTPPort).
				RequestModify(func(r *request.Request) {
					r.HTTP().HTTPHost("edge.example.com")
				}).
				EnsureEventually(10*time.Second, 200*time.Millisecond, framework.ExpectResponseCode(http.StatusOK), func(resp *request.Response) bool {
					return string(resp.Content) == "edge-store-ok"
				})

			// Verify frps HTTPS v2 traffic audit endpoint records edge-h2hs
			trafficEnv := fmPlugWaitV2(frpsWebPort, "/api/v2/proxies/edge-h2hs/traffic", dashTLS, func(e *fmPlugV2Envelope) bool {
				return e.Code == 200 && strings.Contains(string(e.Data), "edge-h2hs")
			})
			framework.ExpectTrue(trafficEnv != nil && trafficEnv.Code == 200)

			// Delete dynamic proxy and confirm traffic stops
			code, _, err = fmPlugHTTPDo(http.MethodDelete, fmt.Sprintf("https://127.0.0.1:%d/api/store/proxies/edge-h2hs", frpcWebPort),
				nil, nil, dashTLS, "", "")
			framework.ExpectNoError(err)
			framework.ExpectEqual(http.StatusOK, code)

			framework.NewRequestExpect(f).
				Port(vhostHTTPPort).
				RequestModify(func(r *request.Request) {
					r.HTTP().HTTPHost("edge.example.com")
				}).
				EnsureEventually(10*time.Second, 200*time.Millisecond, framework.ExpectResponseCode(http.StatusNotFound))
		})
})
