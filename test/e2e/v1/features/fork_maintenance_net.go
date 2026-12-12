package features

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"

	"github.com/fatedier/frp/test/e2e/framework"
	"github.com/fatedier/frp/test/e2e/framework/consts"
	"github.com/fatedier/frp/test/e2e/mock/server/httpserver"
	"github.com/fatedier/frp/test/e2e/mock/server/streamserver"
	"github.com/fatedier/frp/test/e2e/pkg/cert"
	"github.com/fatedier/frp/test/e2e/pkg/port"
	"github.com/fatedier/frp/test/e2e/pkg/process"
	"github.com/fatedier/frp/test/e2e/pkg/request"
	"github.com/fatedier/frp/test/e2e/pkg/rpc"
)

type fmNetV2Envelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

func fmNetHTTPDo(
	client *http.Client,
	method string,
	rawURL string,
	headers map[string]string,
	body []byte,
	user string,
	password string,
) (int, http.Header, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if user != "" || password != "" {
		req.SetBasicAuth(user, password)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	return resp.StatusCode, resp.Header, data, nil
}

func fmNetTLSClient(caCertPEM []byte, serverName string) *http.Client {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caCertPEM)
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				ServerName: serverName,
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

func fmNetAssertPortRebindable(addr string) {
	ln, err := net.Listen("tcp", addr)
	framework.ExpectNoError(err, "expected %s to be released and immediately re-bindable", addr)
	_ = ln.Close()
}

func fmNetStartRawUDPEcho(listenAddr string, maxBuf int) int {
	pc, err := net.ListenPacket("udp", listenAddr)
	framework.ExpectNoError(err)
	ginkgo.DeferCleanup(func() {
		_ = pc.Close()
	})
	go func() {
		buf := make([]byte, maxBuf)
		for {
			n, raddr, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], raddr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func fmNetRawUDPRoundTrip(targetAddr string, payload []byte, readBufSize int, timeout time.Duration) ([]byte, error) {
	raddr, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	buf := make([]byte, readBufSize)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, err
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}

func fmNetStartTLSTerminator(listenAddr string, upstreamAddr string, certPEM []byte, keyPEM []byte) net.Listener {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	framework.ExpectNoError(err)
	ln, err := tls.Listen("tcp", listenAddr, &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
	})
	framework.ExpectNoError(err)
	ginkgo.DeferCleanup(func() {
		_ = ln.Close()
	})
	go func() {
		for {
			clientConn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(cc net.Conn) {
				defer cc.Close()
				upConn, dialErr := net.DialTimeout("tcp", upstreamAddr, 3*time.Second)
				if dialErr != nil {
					return
				}
				defer upConn.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(upConn, cc)
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(cc, upConn)
				}()
				wg.Wait()
			}(clientConn)
		}
	}()
	return ln
}

func fmNetCountEnable0RttWarnings(output string) int {
	count := 0
	for line := range strings.SplitSeq(output, "\n") {
		lower := strings.ToLower(line)
		if ((strings.Contains(lower, "0-rtt") || strings.Contains(lower, "0rtt")) &&
			(strings.Contains(lower, "disabled") || strings.Contains(lower, "token"))) ||
			strings.Contains(lower, "enable0rtt") {
			count++
		}
	}
	return count
}

func fmNetWaitExit(p *process.Process, timeout time.Duration) {
	select {
	case <-p.Done():
	case <-time.After(timeout):
		framework.Failf("process did not exit within %v; output:\n%s", timeout, p.Output())
	}
}

var _ = ginkgo.Describe("[Feature: ForkMaintenance-F1-WebDashboard]", func() {
	f := framework.NewDefaultFramework()

	// F1 Tier 1.1
	ginkgo.It("T1.1 serves frps webServer redirect, anonymous /healthz, /api/serverinfo, and /api/v2/system/info", func() {
		webPort := f.AllocPort()
		remotePort := f.AllocPort()

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		`, webPort)
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "f1-tcp"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = %d
		`, framework.TCPEchoServerPort, remotePort)

		f.RunProcesses(serverConf, []string{clientConf})
		serverPort := f.PortByName(consts.PortServerName)
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", webPort), 5*time.Second))

		noRedirectClient := &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		baseURL := fmt.Sprintf("http://127.0.0.1:%d", webPort)

		code, hdr, _, err := fmNetHTTPDo(noRedirectClient, http.MethodGet, baseURL+"/", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusMovedPermanently, "root redirect status")
		framework.ExpectEqual(hdr.Get("Location"), "/static/", "root redirect location")

		code, _, body, err := fmNetHTTPDo(noRedirectClient, http.MethodGet, baseURL+"/healthz", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK, "/healthz status")
		framework.ExpectEqual(len(body), 0, "/healthz empty body")

		code, _, body, err = fmNetHTTPDo(noRedirectClient, http.MethodGet, baseURL+"/api/serverinfo", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK, "/api/serverinfo status")
		var v1Info map[string]any
		framework.ExpectNoError(json.Unmarshal(body, &v1Info))
		framework.ExpectEqualValues(v1Info["bindPort"], serverPort, "v1 serverinfo bindPort")
		_, hasEnvelope := v1Info["data"]
		framework.ExpectTrue(!hasEnvelope, "v1 serverinfo must not wrap in v2 envelope")

		gomega.Eventually(func(g gomega.Gomega) {
			c, _, b, reqErr := fmNetHTTPDo(noRedirectClient, http.MethodGet, baseURL+"/api/v2/system/info", nil, nil, "", "")
			g.Expect(reqErr).NotTo(gomega.HaveOccurred())
			g.Expect(c).To(gomega.Equal(http.StatusOK))
			var env fmNetV2Envelope
			g.Expect(json.Unmarshal(b, &env)).To(gomega.Succeed())
			g.Expect(env.Code).To(gomega.Equal(200))
			g.Expect(env.Msg).To(gomega.Equal("success"))
			var sysInfo struct {
				Config struct {
					BindPort int `json:"bindPort"`
				} `json:"config"`
				Status struct {
					ClientCounts int64 `json:"clientCounts"`
				} `json:"status"`
			}
			g.Expect(json.Unmarshal(env.Data, &sysInfo)).To(gomega.Succeed())
			g.Expect(sysInfo.Config.BindPort).To(gomega.Equal(serverPort))
			g.Expect(sysInfo.Status.ClientCounts).To(gomega.Equal(int64(1)))
		}, 10*time.Second, 200*time.Millisecond).Should(gomega.Succeed())
	})

	// F1 Tier 1.2
	ginkgo.It("T1.2 serves webServer.assetsDir files, MIME types, and gzip Content-Encoding", func() {
		webPort := f.AllocPort()
		assetsDir := filepath.Join(f.TempDirectory, "web-assets")
		framework.ExpectNoError(os.MkdirAll(assetsDir, 0o755))

		htmlContent := "<!doctype html><html><body>frp-e2e-dashboard</body></html>"
		jsContent := "console.log('frp-e2e-assets');"
		cssContent := "body { background-color: rgb(1, 2, 3); }"
		framework.ExpectNoError(os.WriteFile(filepath.Join(assetsDir, "index.html"), []byte(htmlContent), 0o600))
		framework.ExpectNoError(os.WriteFile(filepath.Join(assetsDir, "app.js"), []byte(jsContent), 0o600))
		framework.ExpectNoError(os.WriteFile(filepath.Join(assetsDir, "style.css"), []byte(cssContent), 0o600))

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		webServer.assetsDir = %q
		`, webPort, assetsDir)

		f.RunProcesses(serverConf, nil)
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", webPort), 5*time.Second))

		rawClient := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DisableCompression: true,
			},
		}
		baseURL := fmt.Sprintf("http://127.0.0.1:%d", webPort)

		code, hdr, body, err := fmNetHTTPDo(rawClient, http.MethodGet, baseURL+"/static/", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)
		framework.ExpectContainSubstring(hdr.Get("Content-Type"), "text/html")
		framework.ExpectEqual(string(body), htmlContent)

		code, hdr, body, err = fmNetHTTPDo(rawClient, http.MethodGet, baseURL+"/static/app.js", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)
		framework.ExpectContainSubstring(hdr.Get("Content-Type"), "javascript")
		framework.ExpectEqual(string(body), jsContent)

		code, hdr, body, err = fmNetHTTPDo(rawClient, http.MethodGet, baseURL+"/static/style.css", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)
		framework.ExpectContainSubstring(hdr.Get("Content-Type"), "text/css")
		framework.ExpectEqual(string(body), cssContent)

		code, hdr, gzBody, err := fmNetHTTPDo(
			rawClient,
			http.MethodGet,
			baseURL+"/static/app.js",
			map[string]string{"Accept-Encoding": "gzip"},
			nil, "", "",
		)
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)
		framework.ExpectEqual(hdr.Get("Content-Encoding"), "gzip")
		gzReader, err := gzip.NewReader(bytes.NewReader(gzBody))
		framework.ExpectNoError(err)
		defer gzReader.Close()
		unzipped, err := io.ReadAll(gzReader)
		framework.ExpectNoError(err)
		framework.ExpectEqual(string(unzipped), jsContent)
	})

	// F1 Tier 1.3
	ginkgo.It("T1.3 enforces HTTP Basic Auth on frps webServer while keeping /healthz anonymous", func() {
		webPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		webServer.user = "dashuser"
		webServer.password = "dashpass"
		`, webPort)

		f.RunProcesses(serverConf, nil)
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", webPort), 5*time.Second))

		httpClient := &http.Client{Timeout: 5 * time.Second}
		baseURL := fmt.Sprintf("http://127.0.0.1:%d", webPort)

		code, _, _, err := fmNetHTTPDo(httpClient, http.MethodGet, baseURL+"/healthz", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)

		for _, path := range []string{"/api/serverinfo", "/api/v2/system/info"} {
			code, hdr, _, err := fmNetHTTPDo(httpClient, http.MethodGet, baseURL+path, nil, nil, "", "")
			framework.ExpectNoError(err)
			framework.ExpectEqual(code, http.StatusUnauthorized, "missing creds on %s", path)
			framework.ExpectContainSubstring(hdr.Get("WWW-Authenticate"), "Basic")

			code, hdr, _, err = fmNetHTTPDo(httpClient, http.MethodGet, baseURL+path, nil, nil, "dashuser", "wrongpass")
			framework.ExpectNoError(err)
			framework.ExpectEqual(code, http.StatusUnauthorized, "wrong creds on %s", path)
			framework.ExpectContainSubstring(hdr.Get("WWW-Authenticate"), "Basic")

			code, _, _, err = fmNetHTTPDo(httpClient, http.MethodGet, baseURL+path, nil, nil, "dashuser", "dashpass")
			framework.ExpectNoError(err)
			framework.ExpectEqual(code, http.StatusOK, "valid creds on %s", path)
		}
	})

	// F1 Tier 1.4
	ginkgo.It("T1.4 manages frpc proxies via /api/status, GET/PUT /api/config, and POST /api/reload", func() {
		adminPort := f.AllocPort()
		p1RemotePort := f.AllocPort()
		p2RemotePort := f.AllocPort()

		serverConf := consts.DefaultServerConfig
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		webServer.addr = "127.0.0.1"
		webServer.port = %d

		[[proxies]]
		name = "p1"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = %d
		`, adminPort, framework.TCPEchoServerPort, p1RemotePort)

		f.RunProcesses(serverConf, []string{clientConf})
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", adminPort), 5*time.Second))
		framework.NewRequestExpect(f).Port(p1RemotePort).Ensure()

		httpClient := &http.Client{Timeout: 5 * time.Second}
		baseURL := fmt.Sprintf("http://127.0.0.1:%d", adminPort)

		code, _, statusBody, err := fmNetHTTPDo(httpClient, http.MethodGet, baseURL+"/api/status", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)
		var statusMap map[string][]struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		}
		framework.ExpectNoError(json.Unmarshal(statusBody, &statusMap))
		framework.ExpectEqual(len(statusMap["tcp"]), 1)
		framework.ExpectEqual(statusMap["tcp"][0].Name, "p1")
		framework.ExpectEqual(statusMap["tcp"][0].Status, "running")

		code, _, rawConf, err := fmNetHTTPDo(httpClient, http.MethodGet, baseURL+"/api/config", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)
		framework.ExpectContainSubstring(string(rawConf), fmt.Sprintf("remotePort = %d", p1RemotePort))

		updatedConf := string(rawConf) + fmt.Sprintf(`
[[proxies]]
name = "p2"
type = "tcp"
localPort = %d
remotePort = %d
`, f.PortByName(framework.TCPEchoServerPort), p2RemotePort)

		code, _, _, err = fmNetHTTPDo(httpClient, http.MethodPut, baseURL+"/api/config", nil, []byte(updatedConf), "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)

		code, _, _, err = fmNetHTTPDo(httpClient, http.MethodPost, baseURL+"/api/reload?strictConfig=true", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)

		framework.NewRequestExpect(f).Port(p1RemotePort).EnsureEventually(5*time.Second, 100*time.Millisecond)
		framework.NewRequestExpect(f).Port(p2RemotePort).EnsureEventually(5*time.Second, 100*time.Millisecond)

		code, _, statusBody2, err := fmNetHTTPDo(httpClient, http.MethodGet, baseURL+"/api/status", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)
		var statusMap2 map[string][]struct {
			Name string `json:"name"`
		}
		framework.ExpectNoError(json.Unmarshal(statusBody2, &statusMap2))
		framework.ExpectEqual(len(statusMap2["tcp"]), 2)
	})

	// F1 Tier 1.5
	ginkgo.It("T1.5 serves /metrics with enablePrometheus = true over webServer.tls HTTPS", func() {
		webPort := f.AllocPort()
		gen := &cert.SelfSignedCertGenerator{}
		artifacts, err := gen.Generate("127.0.0.1")
		framework.ExpectNoError(err)

		crtPath := f.WriteTempFile("web-server.crt", string(artifacts.Cert))
		keyPath := f.WriteTempFile("web-server.key", string(artifacts.Key))

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		enablePrometheus = true
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		webServer.user = "prom"
		webServer.password = "prompass"
		webServer.tls.certFile = %q
		webServer.tls.keyFile = %q
		`, webPort, crtPath, keyPath)

		f.RunProcesses(serverConf, []string{consts.DefaultClientConfig})
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", webPort), 5*time.Second))

		plainClient := &http.Client{Timeout: 2 * time.Second}
		plainCode, _, _, plainErr := fmNetHTTPDo(plainClient, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/healthz", webPort), nil, nil, "", "")
		framework.ExpectTrue(plainErr != nil || plainCode == http.StatusBadRequest,
			"plain HTTP request to TLS webServer must fail or return 400 Bad Request, got code=%d err=%v", plainCode, plainErr)

		tlsClient := fmNetTLSClient(artifacts.CACert, "127.0.0.1")
		httpsBase := fmt.Sprintf("https://127.0.0.1:%d", webPort)

		code, _, _, err := fmNetHTTPDo(tlsClient, http.MethodGet, httpsBase+"/healthz", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)

		code, _, _, err = fmNetHTTPDo(tlsClient, http.MethodGet, httpsBase+"/metrics", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusUnauthorized)

		gomega.Eventually(func(g gomega.Gomega) {
			c, _, b, reqErr := fmNetHTTPDo(tlsClient, http.MethodGet, httpsBase+"/metrics", nil, nil, "prom", "prompass")
			g.Expect(reqErr).NotTo(gomega.HaveOccurred())
			g.Expect(c).To(gomega.Equal(http.StatusOK))
			g.Expect(string(b)).To(gomega.ContainSubstring("frp_server_client_counts"))
		}, 10*time.Second, 150*time.Millisecond).Should(gomega.Succeed())

		code, _, sysBody, err := fmNetHTTPDo(tlsClient, http.MethodGet, httpsBase+"/api/v2/system/info", nil, nil, "prom", "prompass")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)
		var env fmNetV2Envelope
		framework.ExpectNoError(json.Unmarshal(sysBody, &env))
		framework.ExpectEqual(env.Code, 200)
	})

	// F1 Tier 2.1
	ginkgo.It("T2.1 handles built-in dashboard routes cleanly when webServer.assetsDir is empty", func() {
		webPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		`, webPort)

		f.RunProcesses(serverConf, nil)
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", webPort), 5*time.Second))

		noRedirectClient := &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		baseURL := fmt.Sprintf("http://127.0.0.1:%d", webPort)

		code, hdr, _, err := fmNetHTTPDo(noRedirectClient, http.MethodGet, baseURL+"/", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusMovedPermanently)
		framework.ExpectEqual(hdr.Get("Location"), "/static/")

		code, _, _, err = fmNetHTTPDo(noRedirectClient, http.MethodGet, baseURL+"/healthz", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)

		code, _, _, err = fmNetHTTPDo(noRedirectClient, http.MethodGet, baseURL+"/api/serverinfo", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)

		code, _, _, err = fmNetHTTPDo(noRedirectClient, http.MethodGet, baseURL+"/api/v2/system/info", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)

		staticCode, staticHdr, staticBody, err := fmNetHTTPDo(noRedirectClient, http.MethodGet, baseURL+"/static/", nil, nil, "", "")
		framework.ExpectNoError(err)
		switch staticCode {
		case http.StatusOK:
			// Built with embedded web assets (!noweb).
			framework.ExpectContainSubstring(staticHdr.Get("Content-Type"), "text/html")
			framework.ExpectTrue(len(staticBody) > 0, "embedded static index.html should be non-empty")
		case http.StatusNotFound:
			// Built with -tags noweb.
			favCode, _, _, favErr := fmNetHTTPDo(noRedirectClient, http.MethodGet, baseURL+"/favicon.ico", nil, nil, "", "")
			framework.ExpectNoError(favErr)
			framework.ExpectEqual(favCode, http.StatusNotFound)
		default:
			framework.Failf("unexpected /static/ status %d (expected 200 or 404)", staticCode)
		}
	})

	// F1 Tier 2.2
	ginkgo.It("T2.2 enforces frpc CSRF origin and Sec-Fetch-Site protection on mutating requests", func() {
		adminPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		`, adminPort)

		f.RunProcesses(serverConf, []string{clientConf})
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", adminPort), 5*time.Second))

		httpClient := &http.Client{Timeout: 5 * time.Second}
		reloadURL := fmt.Sprintf("http://127.0.0.1:%d/api/reload", adminPort)

		// Cross-origin Origin header -> 403
		code, _, _, err := fmNetHTTPDo(httpClient, http.MethodPost, reloadURL, map[string]string{
			"Origin": "http://evil.com",
		}, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusForbidden)

		// Cross-site Sec-Fetch-Site -> 403
		code, _, _, err = fmNetHTTPDo(httpClient, http.MethodPost, reloadURL, map[string]string{
			"Sec-Fetch-Site": "cross-site",
		}, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusForbidden)

		// Cross-origin Referer -> 403
		code, _, _, err = fmNetHTTPDo(httpClient, http.MethodPost, reloadURL, map[string]string{
			"Referer": "http://evil.com/attack.html",
		}, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusForbidden)

		// Matching loopback Origins -> 200
		for _, origin := range []string{
			fmt.Sprintf("http://127.0.0.1:%d", adminPort),
			fmt.Sprintf("http://localhost:%d", adminPort),
		} {
			code, _, _, err = fmNetHTTPDo(httpClient, http.MethodPost, reloadURL, map[string]string{
				"Origin": origin,
			}, nil, "", "")
			framework.ExpectNoError(err)
			framework.ExpectEqual(code, http.StatusOK, "allowed origin %s", origin)
		}

		// Headerless CLI-style POST -> 200
		code, _, _, err = fmNetHTTPDo(httpClient, http.MethodPost, reloadURL, nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)
	})

	// F1 Tier 2.3
	ginkgo.It("T2.3 handles invalid frpc API inputs without breaking active proxies", func() {
		adminPort := f.AllocPort()
		activePort := f.AllocPort()

		serverConf := consts.DefaultServerConfig
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		webServer.addr = "127.0.0.1"
		webServer.port = %d

		[[proxies]]
		name = "active-tcp"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = %d
		`, adminPort, framework.TCPEchoServerPort, activePort)

		f.RunProcesses(serverConf, []string{clientConf})
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", adminPort), 5*time.Second))
		framework.NewRequestExpect(f).Port(activePort).Ensure()

		httpClient := &http.Client{Timeout: 5 * time.Second}
		baseURL := fmt.Sprintf("http://127.0.0.1:%d", adminPort)

		// Empty PUT /api/config -> 400
		code, _, _, err := fmNetHTTPDo(httpClient, http.MethodPut, baseURL+"/api/config", nil, []byte{}, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusBadRequest)

		// Missing proxy config -> 404
		code, _, _, err = fmNetHTTPDo(httpClient, http.MethodGet, baseURL+"/api/proxy/missing/config", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusNotFound)

		// Write invalid config and POST /api/reload -> 400, active proxy keeps working
		code, _, _, err = fmNetHTTPDo(
			httpClient,
			http.MethodPut,
			baseURL+"/api/config",
			nil,
			[]byte("serverAddr = \"127.0.0.1\"\ntransport.protocol = \"bogus\"\n"),
			"",
			"",
		)
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusOK)

		code, _, _, err = fmNetHTTPDo(httpClient, http.MethodPost, baseURL+"/api/reload?strictConfig=true", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusBadRequest)

		framework.NewRequestExpect(f).Port(activePort).Ensure()
	})

	// F1 Tier 2.4
	ginkgo.It("T2.4 returns 400/404 validation and not-found responses on frps v1 and v2 APIs", func() {
		webPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		`, webPort)

		f.RunProcesses(serverConf, nil)
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", webPort), 5*time.Second))

		httpClient := &http.Client{Timeout: 5 * time.Second}
		baseURL := fmt.Sprintf("http://127.0.0.1:%d", webPort)

		code, _, body, err := fmNetHTTPDo(httpClient, http.MethodGet, baseURL+"/api/v2/clients?pageSize=201", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusBadRequest)
		var env fmNetV2Envelope
		framework.ExpectNoError(json.Unmarshal(body, &env))
		framework.ExpectEqual(env.Code, 400)

		code, _, _, err = fmNetHTTPDo(httpClient, http.MethodPost, baseURL+"/api/v2/system/prune?type=invalid", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusBadRequest)

		code, _, _, err = fmNetHTTPDo(httpClient, http.MethodGet, baseURL+"/api/proxies/missing", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusNotFound)

		code, _, _, err = fmNetHTTPDo(httpClient, http.MethodGet, baseURL+"/api/v2/proxies/missing", nil, nil, "", "")
		framework.ExpectNoError(err)
		framework.ExpectEqual(code, http.StatusNotFound)
	})

	// F1 Tier 2.5
	ginkgo.It("T2.5 fails frps startup cleanly on invalid webServer.tls PEM and releases bindPort", func() {
		bindPort := f.AllocPort()
		webPort := f.AllocPort()
		badCrt := f.WriteTempFile("bad-web.crt", "not-a-valid-pem-cert")
		badKey := f.WriteTempFile("bad-web.key", "not-a-valid-pem-key")

		confPath := f.GenerateConfigFile(fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		webServer.tls.certFile = %q
		webServer.tls.keyFile = %q
		log.level = "trace"
		`, bindPort, webPort, badCrt, badKey))

		p, _, err := f.StartFrps("-c", confPath)
		framework.ExpectNoError(err)
		fmNetWaitExit(p, 5*time.Second)

		out := p.Output()
		framework.ExpectContainSubstring(strings.ToLower(out), "pem")
		fmNetAssertPortRebindable(fmt.Sprintf("127.0.0.1:%d", bindPort))
	})
})

var _ = ginkgo.Describe("[Feature: ForkMaintenance-F2-KCP]", func() {
	f := framework.NewDefaultFramework()

	// F2 Tier 1.1
	ginkgo.It("T1.1 proxies TCP traffic end-to-end over KCP transport", func() {
		kcpPort := f.AllocPort()
		remotePort := port.GenName("KCPTCP")

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		kcpBindPort = %d
		`, kcpPort)
		clientConf := fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		log.level = "trace"
		transport.protocol = "kcp"

		[[proxies]]
		name = "kcp-tcp"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, kcpPort, framework.TCPEchoServerPort, remotePort)

		f.RunProcesses(serverConf, []string{clientConf})
		framework.NewRequestExpect(f).PortName(remotePort).Ensure()
	})

	// F2 Tier 1.2
	ginkgo.It("T1.2 proxies UDP traffic end-to-end over KCP transport", func() {
		kcpPort := f.AllocPort()
		remotePort := port.GenName("KCPUDP")

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		kcpBindPort = %d
		`, kcpPort)
		clientConf := fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		log.level = "trace"
		transport.protocol = "kcp"

		[[proxies]]
		name = "kcp-udp"
		type = "udp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, kcpPort, framework.UDPEchoServerPort, remotePort)

		f.RunProcesses(serverConf, []string{clientConf})
		framework.NewRequestExpect(f).Protocol("udp").PortName(remotePort).EnsureEventually(5*time.Second, 150*time.Millisecond)
	})

	// F2 Tier 1.3
	ginkgo.It("T1.3 serves multiple concurrent KCP clients and proxies sharing kcpBindPort", func() {
		kcpPort := f.AllocPort()
		c1TCP := f.AllocPort()
		c1UDP := f.AllocPort()
		c2TCP := f.AllocPort()
		c2UDP := f.AllocPort()

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		kcpBindPort = %d
		`, kcpPort)

		mkClient := func(name string, tcpPort, udpPort int) string {
			return fmt.Sprintf(`
			serverAddr = "127.0.0.1"
			serverPort = %d
			loginFailExit = false
			log.level = "trace"
			transport.protocol = "kcp"

			[[proxies]]
			name = "%s-tcp"
			type = "tcp"
			localPort = {{ .%s }}
			remotePort = %d

			[[proxies]]
			name = "%s-udp"
			type = "udp"
			localPort = {{ .%s }}
			remotePort = %d
			`, kcpPort, name, framework.TCPEchoServerPort, tcpPort, name, framework.UDPEchoServerPort, udpPort)
		}

		f.RunProcesses(serverConf, []string{
			mkClient("c1", c1TCP, c1UDP),
			mkClient("c2", c2TCP, c2UDP),
		})

		var wg sync.WaitGroup
		errCh := make(chan error, 4)
		for _, tc := range []struct {
			proto string
			port  int
		}{
			{"tcp", c1TCP},
			{"udp", c1UDP},
			{"tcp", c2TCP},
			{"udp", c2UDP},
		} {
			wg.Add(1)
			go func(proto string, p int) {
				defer wg.Done()
				var lastErr error
				deadline := time.Now().Add(8 * time.Second)
				for time.Now().Before(deadline) {
					resp, err := framework.NewRequest().Protocol(proto).Port(p).Timeout(2 * time.Second).Do()
					if err == nil && string(resp.Content) == consts.TestString {
						return
					}
					if err != nil {
						lastErr = err
					} else {
						lastErr = fmt.Errorf("unexpected body %q", string(resp.Content))
					}
					time.Sleep(150 * time.Millisecond)
				}
				errCh <- fmt.Errorf("%s port %d: %w", proto, p, lastErr)
			}(tc.proto, tc.port)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			framework.ExpectNoError(err)
		}
	})

	// F2 Tier 1.4
	ginkgo.It("T1.4 handles parallel streams over KCP with tcpMux = true and tcpMux = false", func() {
		for _, mux := range []bool{true, false} {
			bindPort := f.AllocPort()
			kcpPort := f.AllocPort()
			remotePort := f.AllocPort()

			sPath := f.GenerateConfigFile(fmt.Sprintf(`
			bindAddr = "127.0.0.1"
			bindPort = %d
			kcpBindPort = %d
			transport.tcpMux = %t
			log.level = "trace"
			`, bindPort, kcpPort, mux))

			cPath := f.GenerateConfigFile(fmt.Sprintf(`
			serverAddr = "127.0.0.1"
			serverPort = %d
			loginFailExit = false
			transport.protocol = "kcp"
			transport.tcpMux = %t
			log.level = "trace"

			[[proxies]]
			name = "kcp-mux-%t"
			type = "tcp"
			localPort = %d
			remotePort = %d
			`, kcpPort, mux, mux, f.PortByName(framework.TCPEchoServerPort), remotePort))

			sp, _, err := f.StartFrps("-c", sPath)
			framework.ExpectNoError(err)
			framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second))

			cp, _, err := f.StartFrpc("-c", cPath)
			framework.ExpectNoError(err)
			framework.ExpectNoError(cp.WaitForOutput(fmt.Sprintf("[kcp-mux-%t] start proxy success", mux), 1, 10*time.Second))

			var wg sync.WaitGroup
			errCh := make(chan error, 8)
			for i := range 8 {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					payload := fmt.Sprintf("kcp-mux-%t-stream-%d", mux, idx)
					resp, reqErr := request.New().TCP().Port(remotePort).Timeout(5 * time.Second).Body([]byte(payload)).Do()
					if reqErr != nil {
						errCh <- reqErr
						return
					}
					if string(resp.Content) != payload {
						errCh <- fmt.Errorf("got %q want %q", string(resp.Content), payload)
					}
				}(i)
			}
			wg.Wait()
			close(errCh)
			for reqErr := range errCh {
				framework.ExpectNoError(reqErr)
			}

			_ = cp.Stop()
			_ = sp.Stop()
			fmNetWaitExit(cp, 3*time.Second)
			fmNetWaitExit(sp, 3*time.Second)
		}
	})

	// F2 Tier 1.5
	ginkgo.It("T1.5 reconnects KCP frpc cleanly after frps restarts on the same kcpBindPort", func() {
		bindPort := f.AllocPort()
		kcpPort := f.AllocPort()
		remotePort := f.AllocPort()

		sPath := f.GenerateConfigFile(fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		kcpBindPort = %d
		log.level = "trace"
		`, bindPort, kcpPort))

		cPath := f.GenerateConfigFile(fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		transport.protocol = "kcp"
		transport.tcpMuxKeepaliveInterval = 1
		log.level = "trace"

		[[proxies]]
		name = "kcp-reconn"
		type = "tcp"
		localPort = %d
		remotePort = %d
		`, kcpPort, f.PortByName(framework.TCPEchoServerPort), remotePort))

		sp1, _, err := f.StartFrps("-c", sPath)
		framework.ExpectNoError(err)
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second))

		cp, _, err := f.StartFrpc("-c", cPath)
		framework.ExpectNoError(err)
		framework.ExpectNoError(cp.WaitForOutput("[kcp-reconn] start proxy success", 1, 10*time.Second))
		framework.NewRequestExpect(f).Port(remotePort).Ensure()

		_ = sp1.Stop()
		fmNetWaitExit(sp1, 3*time.Second)
		framework.ExpectNoError(framework.WaitForTCPUnreachable(fmt.Sprintf("127.0.0.1:%d", remotePort), 50*time.Millisecond, 5*time.Second))

		sp2, _, err := f.StartFrps("-c", sPath)
		framework.ExpectNoError(err)
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second))

		framework.NewRequestExpect(f).Port(remotePort).EnsureEventually(25*time.Second, 200*time.Millisecond)
		_ = sp2.Stop()
	})

	// F2 Tier 2.1
	ginkgo.It("T2.1 allows kcpBindPort == bindPort with concurrent TCP and KCP clients", func() {
		tcpProxyPort := port.GenName("KCPCoexistTCP")
		kcpProxyPort := port.GenName("KCPCoexistKCP")

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		kcpBindPort = {{ .%s }}
		`, consts.PortServerName)

		tcpClientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "tcp"

		[[proxies]]
		name = "tcp-client"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, framework.TCPEchoServerPort, tcpProxyPort)

		kcpClientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "kcp"

		[[proxies]]
		name = "kcp-client"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, framework.TCPEchoServerPort, kcpProxyPort)

		f.RunProcesses(serverConf, []string{tcpClientConf, kcpClientConf})
		framework.NewRequestExpect(f).PortName(tcpProxyPort).Ensure()
		framework.NewRequestExpect(f).PortName(kcpProxyPort).Ensure()
	})

	// F2 Tier 2.2
	ginkgo.It("T2.2 exits KCP frpc on login failure when kcpBindPort = 0 and loginFailExit = true", func() {
		bindPort := f.AllocPort()
		wrongPort := f.AllocPort()

		sPath := f.GenerateConfigFile(fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		kcpBindPort = 0
		log.level = "trace"
		`, bindPort))
		sp, _, err := f.StartFrps("-c", sPath)
		framework.ExpectNoError(err)
		defer func() { _ = sp.Stop() }()
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second))

		cPath := f.GenerateConfigFile(fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = true
		transport.protocol = "kcp"
		transport.tls.enable = false
		transport.dialServerTimeout = 1
		log.level = "trace"
		`, wrongPort))

		cp, _, err := f.StartFrpc("-c", cPath)
		framework.ExpectNoError(err)
		fmNetWaitExit(cp, 15*time.Second)
		out := strings.ToLower(cp.Output())
		framework.ExpectTrue(
			strings.Contains(out, "error") || strings.Contains(out, "failed"),
			"expected login failure output, got:\n%s", cp.Output(),
		)
	})

	// F2 Tier 2.3
	ginkgo.It("T2.3 preserves integrity of a 32 KiB payload (> 1350 MTU) over KCP stream mode", func() {
		kcpPort := f.AllocPort()
		localPort := f.AllocPort()
		remotePort := port.GenName("KCP32K")

		f.RunServer("", streamserver.New(streamserver.TCP, streamserver.WithBindPort(localPort)))

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		kcpBindPort = %d
		`, kcpPort)
		clientConf := fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		log.level = "trace"
		transport.protocol = "kcp"

		[[proxies]]
		name = "kcp-large"
		type = "tcp"
		localPort = %d
		remotePort = {{ .%s }}
		`, kcpPort, localPort, remotePort)

		f.RunProcesses(serverConf, []string{clientConf})

		payload := make([]byte, 32*1024)
		for i := range payload {
			payload[i] = byte('A' + (i % 26))
		}
		resp, err := request.New().TCP().Port(f.PortByName(remotePort)).Timeout(10 * time.Second).Body(payload).Do()
		framework.ExpectNoError(err)
		framework.ExpectEqual(len(resp.Content), len(payload))
		framework.ExpectTrue(bytes.Equal(resp.Content, payload), "32 KiB KCP stream payload mismatch")
	})

	// F2 Tier 2.4
	ginkgo.It("T2.4 completes rapid sequential KCP client connect/transfer/disconnect cycles cleanly", func() {
		bindPort := f.AllocPort()
		kcpPort := f.AllocPort()

		sPath := f.GenerateConfigFile(fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		kcpBindPort = %d
		transport.tcpMux = false
		transport.heartbeatTimeout = 2
		log.level = "trace"
		`, bindPort, kcpPort))
		sp, _, err := f.StartFrps("-c", sPath)
		framework.ExpectNoError(err)
		defer func() { _ = sp.Stop() }()
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second))

		for i := range 6 {
			remotePort := f.AllocPort()
			cPath := f.GenerateConfigFile(fmt.Sprintf(`
			serverAddr = "127.0.0.1"
			serverPort = %d
			loginFailExit = false
			transport.protocol = "kcp"
			transport.tcpMux = false
			transport.heartbeatInterval = 1
			transport.heartbeatTimeout = 2
			log.level = "trace"

			[[proxies]]
			name = "kcp-cycle-%d"
			type = "tcp"
			localPort = %d
			remotePort = %d
			`, kcpPort, i, f.PortByName(framework.TCPEchoServerPort), remotePort))

			cp, _, err := f.StartFrpc("-c", cPath)
			framework.ExpectNoError(err)
			framework.ExpectNoError(cp.WaitForOutput(fmt.Sprintf("[kcp-cycle-%d] start proxy success", i), 1, 10*time.Second))
			framework.NewRequestExpect(f).Port(remotePort).Ensure()

			_ = cp.Stop()
			fmNetWaitExit(cp, 3*time.Second)
			framework.ExpectNoError(framework.WaitForTCPUnreachable(fmt.Sprintf("127.0.0.1:%d", remotePort), 50*time.Millisecond, 6*time.Second))
		}
	})

	// F2 Tier 2.5
	ginkgo.It("T2.5 supports KCP with transport.tls.enable = true and false", func() {
		kcpPort := f.AllocPort()
		tlsTCP := port.GenName("KCPTLSTrueTCP")
		tlsUDP := port.GenName("KCPTLSTrueUDP")
		plainTCP := port.GenName("KCPTLSFalseTCP")
		plainUDP := port.GenName("KCPTLSFalseUDP")

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		kcpBindPort = %d
		`, kcpPort)

		mkClient := func(tlsEnable bool, tcpPortName, udpPortName string) string {
			return fmt.Sprintf(`
			serverAddr = "127.0.0.1"
			serverPort = %d
			loginFailExit = false
			log.level = "trace"
			transport.protocol = "kcp"
			transport.tls.enable = %t

			[[proxies]]
			name = "tcp-%t"
			type = "tcp"
			localPort = {{ .%s }}
			remotePort = {{ .%s }}

			[[proxies]]
			name = "udp-%t"
			type = "udp"
			localPort = {{ .%s }}
			remotePort = {{ .%s }}
			`, kcpPort, tlsEnable, tlsEnable, framework.TCPEchoServerPort, tcpPortName, tlsEnable, framework.UDPEchoServerPort, udpPortName)
		}

		f.RunProcesses(serverConf, []string{
			mkClient(true, tlsTCP, tlsUDP),
			mkClient(false, plainTCP, plainUDP),
		})

		framework.NewRequestExpect(f).PortName(tlsTCP).Ensure()
		framework.NewRequestExpect(f).Protocol("udp").PortName(tlsUDP).EnsureEventually(5*time.Second, 150*time.Millisecond)
		framework.NewRequestExpect(f).PortName(plainTCP).Ensure()
		framework.NewRequestExpect(f).Protocol("udp").PortName(plainUDP).EnsureEventually(5*time.Second, 150*time.Millisecond)
	})
})

var _ = ginkgo.Describe("[Feature: ForkMaintenance-F3-WS-HTTPS-TCPMux]", func() {
	f := framework.NewDefaultFramework()

	// F3 Tier 1.1
	ginkgo.It("T1.1 proxies TCP and UDP traffic over websocket transport", func() {
		tcpPort := port.GenName("WSTCP")
		udpPort := port.GenName("WSUDP")

		serverConf := consts.DefaultServerConfig
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "websocket"

		[[proxies]]
		name = "ws-tcp"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}

		[[proxies]]
		name = "ws-udp"
		type = "udp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, framework.TCPEchoServerPort, tcpPort, framework.UDPEchoServerPort, udpPort)

		f.RunProcesses(serverConf, []string{clientConf})
		framework.NewRequestExpect(f).PortName(tcpPort).Ensure()
		framework.NewRequestExpect(f).Protocol("udp").PortName(udpPort).EnsureEventually(5*time.Second, 150*time.Millisecond)
	})

	// F3 Tier 1.2
	ginkgo.It("T1.2 proxies over wss through a CA-signed TLS terminator into frps websocket", func() {
		gen := &cert.SelfSignedCertGenerator{}
		caArtifacts, err := gen.Generate("127.0.0.1")
		framework.ExpectNoError(err)

		gen.SetCA(caArtifacts.CAKey, caArtifacts.CACert)
		leafArtifacts, err := gen.Generate("127.0.0.1")
		framework.ExpectNoError(err)

		caFile := f.WriteTempFile("wss-ca.crt", string(caArtifacts.CACert))

		bindPort := f.AllocPort()
		tlsTermPort := f.AllocPort()
		tcpRemote := f.AllocPort()
		udpRemote := f.AllocPort()

		sPath := f.GenerateConfigFile(fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		log.level = "trace"
		`, bindPort))
		sp, _, err := f.StartFrps("-c", sPath)
		framework.ExpectNoError(err)
		defer func() { _ = sp.Stop() }()
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second))

		fmNetStartTLSTerminator(
			fmt.Sprintf("127.0.0.1:%d", tlsTermPort),
			fmt.Sprintf("127.0.0.1:%d", bindPort),
			leafArtifacts.Cert,
			leafArtifacts.Key,
		)

		cPath := f.GenerateConfigFile(fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		transport.protocol = "wss"
		transport.tls.trustedCaFile = %q
		log.level = "trace"

		[[proxies]]
		name = "wss-tcp"
		type = "tcp"
		localPort = %d
		remotePort = %d

		[[proxies]]
		name = "wss-udp"
		type = "udp"
		localPort = %d
		remotePort = %d
		`, tlsTermPort, caFile,
			f.PortByName(framework.TCPEchoServerPort), tcpRemote,
			f.PortByName(framework.UDPEchoServerPort), udpRemote))

		cp, _, err := f.StartFrpc("-c", cPath)
		framework.ExpectNoError(err)
		defer func() { _ = cp.Stop() }()
		framework.ExpectNoError(cp.WaitForOutput("[wss-tcp] start proxy success", 1, 10*time.Second))
		framework.ExpectNoError(cp.WaitForOutput("[wss-udp] start proxy success", 1, 10*time.Second))

		framework.NewRequestExpect(f).Port(tcpRemote).Ensure()
		framework.NewRequestExpect(f).Protocol("udp").Port(udpRemote).EnsureEventually(5*time.Second, 150*time.Millisecond)
	})

	// F3 Tier 1.3
	ginkgo.It("T1.3 routes multi-domain HTTPS SNI traffic on vhostHTTPSPort", func() {
		vhostHTTPSPort := f.AllocPort()
		alphaPort := f.AllocPort()
		betaPort := f.AllocPort()

		alphaArtifacts, err := (&cert.SelfSignedCertGenerator{}).Generate("alpha.example.com")
		framework.ExpectNoError(err)
		alphaPair, err := tls.X509KeyPair(alphaArtifacts.Cert, alphaArtifacts.Key)
		framework.ExpectNoError(err)
		f.RunServer("", httpserver.New(
			httpserver.WithBindPort(alphaPort),
			httpserver.WithTLSConfig(&tls.Config{Certificates: []tls.Certificate{alphaPair}}),
			httpserver.WithResponse([]byte("alpha-backend")),
		))

		betaArtifacts, err := (&cert.SelfSignedCertGenerator{}).Generate("beta.example.com")
		framework.ExpectNoError(err)
		betaPair, err := tls.X509KeyPair(betaArtifacts.Cert, betaArtifacts.Key)
		framework.ExpectNoError(err)
		f.RunServer("", httpserver.New(
			httpserver.WithBindPort(betaPort),
			httpserver.WithTLSConfig(&tls.Config{Certificates: []tls.Certificate{betaPair}}),
			httpserver.WithResponse([]byte("beta-backend")),
		))

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPSPort = %d
		`, vhostHTTPSPort)
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "https-alpha"
		type = "https"
		localPort = %d
		customDomains = ["alpha.example.com"]

		[[proxies]]
		name = "https-beta"
		type = "https"
		localPort = %d
		customDomains = ["beta.example.com"]
		`, alphaPort, betaPort)

		f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).Port(vhostHTTPSPort).RequestModify(func(r *request.Request) {
			r.HTTPS().HTTPHost("alpha.example.com").TLSConfig(&tls.Config{
				ServerName:         "alpha.example.com",
				InsecureSkipVerify: true,
			})
		}).ExpectResp([]byte("alpha-backend")).Ensure()

		framework.NewRequestExpect(f).Port(vhostHTTPSPort).RequestModify(func(r *request.Request) {
			r.HTTPS().HTTPHost("beta.example.com").TLSConfig(&tls.Config{
				ServerName:         "beta.example.com",
				InsecureSkipVerify: true,
			})
		}).ExpectResp([]byte("beta-backend")).Ensure()
	})

	// F3 Tier 1.4
	ginkgo.It("T1.4 forwards TCP payload after 200 OK on tcpmuxHTTPConnectPort with tcpmuxPassthrough = false", func() {
		muxPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		tcpmuxHTTPConnectPort = %d
		tcpmuxPassthrough = false
		`, muxPort)
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "tcpmux-std"
		type = "tcpmux"
		multiplexer = "httpconnect"
		localPort = {{ .%s }}
		customDomains = ["svc.example.com"]
		`, framework.TCPEchoServerPort)

		f.RunProcesses(serverConf, []string{clientConf})

		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", muxPort), 3*time.Second)
		framework.ExpectNoError(err)
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		_, err = io.WriteString(conn, "CONNECT svc.example.com:80 HTTP/1.1\r\nHost: svc.example.com:80\r\n\r\n")
		framework.ExpectNoError(err)

		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		framework.ExpectNoError(err)
		_ = resp.Body.Close()
		framework.ExpectEqual(resp.StatusCode, http.StatusOK)

		_, err = rpc.WriteBytes(conn, []byte("tcpmux-payload"))
		framework.ExpectNoError(err)
		echoed, err := rpc.ReadBytes(br)
		framework.ExpectNoError(err)
		framework.ExpectEqual(string(echoed), "tcpmux-payload")
	})

	// F3 Tier 1.5
	ginkgo.It("T1.5 forwards raw CONNECT on tcpmuxHTTPConnectPort when tcpmuxPassthrough = true with Basic Auth", func() {
		muxPort := f.AllocPort()
		backendPort := f.AllocPort()

		var seenHost string
		var seenAuth string
		var handlerErr error
		f.RunServer("", streamserver.New(
			streamserver.TCP,
			streamserver.WithBindPort(backendPort),
			streamserver.WithCustomHandler(func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					handlerErr = err
					return
				}
				seenHost = req.Host
				seenAuth = req.Header.Get("Proxy-Authorization")
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				msgBytes, err := rpc.ReadBytes(br)
				if err != nil {
					handlerErr = err
					return
				}
				_, _ = rpc.WriteBytes(c, msgBytes)
			}),
		))

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		tcpmuxHTTPConnectPort = %d
		tcpmuxPassthrough = true
		`, muxPort)
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "tcpmux-pass"
		type = "tcpmux"
		multiplexer = "httpconnect"
		localPort = %d
		customDomains = ["pass.example.com"]
		httpUser = "muxuser"
		httpPassword = "muxpass"
		`, backendPort)

		f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).
			RequestModify(func(r *request.Request) {
				r.Addr("pass.example.com").
					Proxy(fmt.Sprintf("http://muxuser:muxpass@127.0.0.1:%d", muxPort)).
					Body([]byte("pass-ok"))
			}).
			ExpectResp([]byte("pass-ok")).
			Ensure()

		framework.ExpectNoError(handlerErr)
		framework.ExpectEqual(seenHost, "pass.example.com")
		framework.ExpectTrue(strings.HasPrefix(seenAuth, "Basic "), "expected Proxy-Authorization forwarded to backend, got %q", seenAuth)
	})

	// F3 Tier 2.1
	ginkgo.It("T2.1 releases earlier bindPort when vhostHTTPSPort fails to bind at frps startup", func() {
		bindPort := f.AllocPort()
		occupiedHTTPSPort := f.AllocPort()

		blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", occupiedHTTPSPort))
		framework.ExpectNoError(err)
		defer blocker.Close()

		confPath := f.GenerateConfigFile(fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		proxyBindAddr = "127.0.0.1"
		bindPort = %d
		vhostHTTPSPort = %d
		log.level = "trace"
		`, bindPort, occupiedHTTPSPort))

		p, _, err := f.StartFrps("-c", confPath)
		framework.ExpectNoError(err)
		fmNetWaitExit(p, 5*time.Second)

		out := strings.ToLower(p.Output())
		framework.ExpectTrue(
			strings.Contains(out, "address already in use") || strings.Contains(out, "bind") || strings.Contains(out, "error"),
			"expected bind error output, got:\n%s", p.Output(),
		)
		fmNetAssertPortRebindable(fmt.Sprintf("127.0.0.1:%d", bindPort))
	})

	// F3 Tier 2.2
	ginkgo.It("T2.2 fails cleanly on tcpmuxHTTPConnectPort conflict and releases bindPort+tcpmux on webServer conflict", func() {
		// Part A: tcpmuxHTTPConnectPort already occupied -> exits cleanly without hanging
		bindPortA := f.AllocPort()
		occupiedMuxPort := f.AllocPort()
		muxBlocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", occupiedMuxPort))
		framework.ExpectNoError(err)
		defer muxBlocker.Close()

		confA := f.GenerateConfigFile(fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		proxyBindAddr = "127.0.0.1"
		bindPort = %d
		tcpmuxHTTPConnectPort = %d
		log.level = "trace"
		`, bindPortA, occupiedMuxPort))
		pA, _, err := f.StartFrps("-c", confA)
		framework.ExpectNoError(err)
		fmNetWaitExit(pA, 5*time.Second)

		// Part B: tcpmuxHTTPConnectPort + bindPort succeed, then webServer.port fails -> both earlier ports released
		bindPortB := f.AllocPort()
		muxPortB := f.AllocPort()
		occupiedWebPort := f.AllocPort()
		webBlocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", occupiedWebPort))
		framework.ExpectNoError(err)
		defer webBlocker.Close()

		confB := f.GenerateConfigFile(fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		proxyBindAddr = "127.0.0.1"
		bindPort = %d
		tcpmuxHTTPConnectPort = %d
		webServer.addr = "127.0.0.1"
		webServer.port = %d
		log.level = "trace"
		`, bindPortB, muxPortB, occupiedWebPort))
		pB, _, err := f.StartFrps("-c", confB)
		framework.ExpectNoError(err)
		fmNetWaitExit(pB, 5*time.Second)

		fmNetAssertPortRebindable(fmt.Sprintf("127.0.0.1:%d", bindPortB))
		fmNetAssertPortRebindable(fmt.Sprintf("127.0.0.1:%d", muxPortB))
	})

	// F3 Tier 2.3
	ginkgo.It("T2.3 shares vhostHTTPSPort == bindPort with disableCustomTLSFirstByte = false and rejects unknown SNI", func() {
		knownPort := f.AllocPort()
		knownArtifacts, err := (&cert.SelfSignedCertGenerator{}).Generate("known.example.com")
		framework.ExpectNoError(err)
		knownPair, err := tls.X509KeyPair(knownArtifacts.Cert, knownArtifacts.Key)
		framework.ExpectNoError(err)

		f.RunServer("", httpserver.New(
			httpserver.WithBindPort(knownPort),
			httpserver.WithTLSConfig(&tls.Config{Certificates: []tls.Certificate{knownPair}}),
			httpserver.WithResponse([]byte("shared-sni-ok")),
		))

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		vhostHTTPSPort = {{ .%s }}
		`, consts.PortServerName)
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.tls.disableCustomTLSFirstByte = false

		[[proxies]]
		name = "shared-https"
		type = "https"
		localPort = %d
		customDomains = ["known.example.com"]
		`, knownPort)

		f.RunProcesses(serverConf, []string{clientConf})
		sharedPort := f.PortByName(consts.PortServerName)

		framework.NewRequestExpect(f).Port(sharedPort).RequestModify(func(r *request.Request) {
			r.HTTPS().HTTPHost("known.example.com").TLSConfig(&tls.Config{
				ServerName:         "known.example.com",
				InsecureSkipVerify: true,
			})
		}).ExpectResp([]byte("shared-sni-ok")).Ensure()

		framework.NewRequestExpect(f).Port(sharedPort).RequestModify(func(r *request.Request) {
			r.HTTPS().HTTPHost("unknown.example.com").TLSConfig(&tls.Config{
				ServerName:         "unknown.example.com",
				InsecureSkipVerify: true,
			})
		}).ExpectError(true).Ensure()
	})

	// F3 Tier 2.4
	ginkgo.It("T2.4 returns 407 on bad tcpmux auth and 404 on non-CONNECT or unknown domain", func() {
		muxPort := f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		tcpmuxHTTPConnectPort = %d
		`, muxPort)
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		[[proxies]]
		name = "tcpmux-auth"
		type = "tcpmux"
		multiplexer = "httpconnect"
		localPort = {{ .%s }}
		customDomains = ["auth.example.com"]
		httpUser = "u1"
		httpPassword = "p1"
		`, framework.TCPEchoServerPort)

		f.RunProcesses(serverConf, []string{clientConf})

		sendRawHTTP := func(rawReq string) *http.Response {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", muxPort), 3*time.Second)
			framework.ExpectNoError(err)
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, err = io.WriteString(conn, rawReq)
			framework.ExpectNoError(err)
			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
			framework.ExpectNoError(err)
			_ = resp.Body.Close()
			return resp
		}

		// Bad Proxy-Authorization -> 407
		resp407 := sendRawHTTP("CONNECT auth.example.com:80 HTTP/1.1\r\nHost: auth.example.com:80\r\nProxy-Authorization: Basic dTE6d3Jvbmc=\r\n\r\n")
		framework.ExpectEqual(resp407.StatusCode, http.StatusProxyAuthRequired)
		framework.ExpectContainSubstring(resp407.Header.Get("Proxy-Authenticate"), "Basic")

		// Non-CONNECT -> connection rejected/closed cleanly (or 404)
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", muxPort), 3*time.Second)
		framework.ExpectNoError(err)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = io.WriteString(conn, "GET http://auth.example.com/ HTTP/1.1\r\nHost: auth.example.com\r\n\r\n")
		framework.ExpectNoError(err)
		respGet, readErr := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
		_ = conn.Close()
		if readErr == nil {
			_ = respGet.Body.Close()
			framework.ExpectEqual(respGet.StatusCode, http.StatusNotFound)
		}

		// Unknown domain -> 404
		respUnknown404 := sendRawHTTP("CONNECT missing.example.com:80 HTTP/1.1\r\nHost: missing.example.com:80\r\n\r\n")
		framework.ExpectEqual(respUnknown404.StatusCode, http.StatusNotFound)
	})

	// F3 Tier 2.5
	ginkgo.It("T2.5 handles rapid websocket connect/close cycles and releases bindPort cleanly on frps shutdown", func() {
		bindPort := f.AllocPort()
		sPath := f.GenerateConfigFile(fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		log.level = "trace"
		`, bindPort))

		sp, _, err := f.StartFrps("-c", sPath)
		framework.ExpectNoError(err)
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second))

		for i := range 5 {
			remotePort := f.AllocPort()
			cPath := f.GenerateConfigFile(fmt.Sprintf(`
			serverAddr = "127.0.0.1"
			serverPort = %d
			loginFailExit = false
			transport.protocol = "websocket"
			log.level = "trace"

			[[proxies]]
			name = "ws-cycle-%d"
			type = "tcp"
			localPort = %d
			remotePort = %d
			`, bindPort, i, f.PortByName(framework.TCPEchoServerPort), remotePort))

			cp, _, err := f.StartFrpc("-c", cPath)
			framework.ExpectNoError(err)
			framework.ExpectNoError(cp.WaitForOutput(fmt.Sprintf("[ws-cycle-%d] start proxy success", i), 1, 10*time.Second))
			framework.NewRequestExpect(f).Port(remotePort).Ensure()

			_ = cp.Stop()
			fmNetWaitExit(cp, 3*time.Second)
		}

		_ = sp.Stop()
		fmNetWaitExit(sp, 3*time.Second)
		fmNetAssertPortRebindable(fmt.Sprintf("127.0.0.1:%d", bindPort))
	})
})

var _ = ginkgo.Describe("[Feature: ForkMaintenance-F4-BinaryUDP]", func() {
	f := framework.NewDefaultFramework()

	// F4 Tier 1.1
	ginkgo.It("T1.1 relays udp proxy over wireProtocol = v2 happy path", func() {
		udpPort := port.GenName("F4V2UDP")
		serverConf := consts.DefaultServerConfig
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.wireProtocol = "v2"

		[[proxies]]
		name = "v2-udp"
		type = "udp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, framework.UDPEchoServerPort, udpPort)

		f.RunProcesses(serverConf, []string{clientConf})
		framework.NewRequestExpect(f).Protocol("udp").PortName(udpPort).EnsureEventually(5*time.Second, 150*time.Millisecond)
	})

	// F4 Tier 1.2
	ginkgo.It("T1.2 relays sudp proxy and visitor over wireProtocol = v2 happy path", func() {
		bindPort := port.GenName("F4V2SUDP")
		serverConf := consts.DefaultServerConfig
		proxyClientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "u1"
		transport.wireProtocol = "v2"

		[[proxies]]
		name = "v2-sudp"
		type = "sudp"
		secretKey = "sudp-sk"
		localPort = {{ .%s }}
		`, framework.UDPEchoServerPort)
		visitorClientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "u1"
		transport.wireProtocol = "v2"

		[[visitors]]
		name = "v2-sudp-v"
		type = "sudp"
		serverName = "v2-sudp"
		secretKey = "sudp-sk"
		bindPort = {{ .%s }}
		`, bindPort)

		f.RunProcesses(serverConf, []string{proxyClientConf, visitorClientConf})
		framework.NewRequestExpect(f).Protocol("udp").PortName(bindPort).EnsureEventually(5*time.Second, 150*time.Millisecond)
	})

	// F4 Tier 1.3
	ginkgo.It("T1.3 relays v2 UDP over kcp and websocket transports", func() {
		kcpPort := f.AllocPort()
		kcpUDP := port.GenName("F4V2KCPUDP")
		wsUDP := port.GenName("F4V2WSUDP")

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		kcpBindPort = %d
		`, kcpPort)
		kcpClientConf := fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		log.level = "trace"
		transport.protocol = "kcp"
		transport.wireProtocol = "v2"

		[[proxies]]
		name = "v2-kcp-udp"
		type = "udp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, kcpPort, framework.UDPEchoServerPort, kcpUDP)
		wsClientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "websocket"
		transport.wireProtocol = "v2"

		[[proxies]]
		name = "v2-ws-udp"
		type = "udp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, framework.UDPEchoServerPort, wsUDP)

		f.RunProcesses(serverConf, []string{kcpClientConf, wsClientConf})
		framework.NewRequestExpect(f).Protocol("udp").PortName(kcpUDP).EnsureEventually(5*time.Second, 150*time.Millisecond)
		framework.NewRequestExpect(f).Protocol("udp").PortName(wsUDP).EnsureEventually(5*time.Second, 150*time.Millisecond)
	})

	// F4 Tier 1.4
	ginkgo.It("T1.4 bridges mixed v1 sudp proxy with v2 sudp visitor", func() {
		bindPort := port.GenName("F4MixedSUDP")
		serverConf := consts.DefaultServerConfig
		v1ProxyConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "mix"
		transport.wireProtocol = "v1"

		[[proxies]]
		name = "mix-sudp"
		type = "sudp"
		secretKey = "mix-sk"
		localPort = {{ .%s }}
		`, framework.UDPEchoServerPort)
		v2VisitorConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "mix"
		transport.wireProtocol = "v2"

		[[visitors]]
		name = "mix-sudp-v"
		type = "sudp"
		serverName = "mix-sudp"
		secretKey = "mix-sk"
		bindPort = {{ .%s }}
		`, bindPort)

		f.RunProcesses(serverConf, []string{v1ProxyConf, v2VisitorConf})
		framework.NewRequestExpect(f).Protocol("udp").PortName(bindPort).EnsureEventually(5*time.Second, 150*time.Millisecond)
	})

	// F4 Tier 1.5
	ginkgo.It("T1.5 relays IPv6 [::1] udp and sudp over wireProtocol = v2", func() {
		probe, err := net.ListenPacket("udp6", "[::1]:0")
		if err != nil {
			ginkgo.Skip(fmt.Sprintf("host lacks IPv6 loopback [::1]: %v", err))
		}
		_ = probe.Close()

		localV6Port := fmNetStartRawUDPEcho("[::1]:0", 4096)
		udpRemotePort := f.AllocPort()
		sudpVisitorPort := f.AllocPort()

		serverConf := consts.DefaultServerConfig + `
		bindAddr = "::"
		`
		proxyClientConf := `
		serverAddr = "::1"
		serverPort = {{ .` + consts.PortServerName + ` }}
		loginFailExit = false
		log.level = "trace"
		user = "v6user"
		transport.wireProtocol = "v2"

		[[proxies]]
		name = "v6-udp"
		type = "udp"
		localIP = "::1"
		localPort = ` + strconv.Itoa(localV6Port) + `
		remotePort = ` + strconv.Itoa(udpRemotePort) + `

		[[proxies]]
		name = "v6-sudp"
		type = "sudp"
		secretKey = "v6-sk"
		localIP = "::1"
		localPort = ` + strconv.Itoa(localV6Port) + `
		`
		visitorClientConf := `
		serverAddr = "::1"
		serverPort = {{ .` + consts.PortServerName + ` }}
		loginFailExit = false
		log.level = "trace"
		user = "v6user"
		transport.wireProtocol = "v2"

		[[visitors]]
		name = "v6-sudp-v"
		type = "sudp"
		serverName = "v6-sudp"
		secretKey = "v6-sk"
		bindAddr = "::1"
		bindPort = ` + strconv.Itoa(sudpVisitorPort) + `
		`

		f.RunProcesses(serverConf, []string{proxyClientConf, visitorClientConf})

		gomega.Eventually(func(g gomega.Gomega) {
			out, rtErr := fmNetRawUDPRoundTrip(fmt.Sprintf("[::1]:%d", udpRemotePort), []byte("ipv6-v2-udp"), 4096, 2*time.Second)
			g.Expect(rtErr).NotTo(gomega.HaveOccurred())
			g.Expect(string(out)).To(gomega.Equal("ipv6-v2-udp"))
		}, 10*time.Second, 150*time.Millisecond).Should(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			out, rtErr := fmNetRawUDPRoundTrip(fmt.Sprintf("[::1]:%d", sudpVisitorPort), []byte("ipv6-v2-sudp"), 4096, 2*time.Second)
			g.Expect(rtErr).NotTo(gomega.HaveOccurred())
			g.Expect(string(out)).To(gomega.Equal("ipv6-v2-sudp"))
		}, 10*time.Second, 150*time.Millisecond).Should(gomega.Succeed())
	})

	// F4 Tier 2.1
	ginkgo.It("T2.1 relays zero-byte (0B) raw UDP datagrams through v2 udp and sudp", func() {
		localRawPort := fmNetStartRawUDPEcho("127.0.0.1:0", 2048)
		udpRemotePort := f.AllocPort()
		sudpBindPort := f.AllocPort()

		serverConf := consts.DefaultServerConfig
		proxyConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "zuser"
		transport.wireProtocol = "v2"

		[[proxies]]
		name = "zero-udp"
		type = "udp"
		localPort = %d
		remotePort = %d

		[[proxies]]
		name = "zero-sudp"
		type = "sudp"
		secretKey = "zero-sk"
		localPort = %d
		`, localRawPort, udpRemotePort, localRawPort)
		visitorConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "zuser"
		transport.wireProtocol = "v2"

		[[visitors]]
		name = "zero-sudp-v"
		type = "sudp"
		serverName = "zero-sudp"
		secretKey = "zero-sk"
		bindPort = %d
		`, sudpBindPort)

		f.RunProcesses(serverConf, []string{proxyConf, visitorConf})

		for _, targetPort := range []int{udpRemotePort, sudpBindPort} {
			gomega.Eventually(func(g gomega.Gomega) {
				out, rtErr := fmNetRawUDPRoundTrip(fmt.Sprintf("127.0.0.1:%d", targetPort), []byte{}, 64, 1500*time.Millisecond)
				g.Expect(rtErr).NotTo(gomega.HaveOccurred())
				g.Expect(len(out)).To(gomega.Equal(0))
			}, 10*time.Second, 150*time.Millisecond).Should(gomega.Succeed())
		}
	})

	// F4 Tier 2.2
	ginkgo.It("T2.2 respects udpPacketSize boundary (1500 default truncation vs 8192 passing 4096B datagram)", func() {
		localRawPort := fmNetStartRawUDPEcho("127.0.0.1:0", 16384)
		payload4K := bytes.Repeat([]byte("Z"), 4096)

		// Default udpPacketSize = 1500 truncates 4096B datagrams
		bindDefault := f.AllocPort()
		remoteDefault := f.AllocPort()
		sDefault := f.GenerateConfigFile(fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		log.level = "trace"
		`, bindDefault))
		cDefault := f.GenerateConfigFile(fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		transport.wireProtocol = "v2"
		log.level = "trace"

		[[proxies]]
		name = "udp-1500"
		type = "udp"
		localPort = %d
		remotePort = %d
		`, bindDefault, localRawPort, remoteDefault))
		sp1, _, err := f.StartFrps("-c", sDefault)
		framework.ExpectNoError(err)
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindDefault), 5*time.Second))
		cp1, _, err := f.StartFrpc("-c", cDefault)
		framework.ExpectNoError(err)
		framework.ExpectNoError(cp1.WaitForOutput("[udp-1500] start proxy success", 1, 10*time.Second))

		outDefault, err := fmNetRawUDPRoundTrip(fmt.Sprintf("127.0.0.1:%d", remoteDefault), payload4K, 8192, 2*time.Second)
		if err == nil {
			framework.ExpectTrue(len(outDefault) <= 1500, "default udpPacketSize=1500 must not pass intact 4096B, got %d", len(outDefault))
		}
		_ = cp1.Stop()
		_ = sp1.Stop()
		fmNetWaitExit(cp1, 3*time.Second)
		fmNetWaitExit(sp1, 3*time.Second)

		// Raised udpPacketSize = 8192 passes 4096B intact
		remoteRaised := port.GenName("F4UDPRaised8K")
		serverConf := consts.DefaultServerConfig + `
		udpPacketSize = 8192
		`
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		udpPacketSize = 8192
		transport.wireProtocol = "v2"

		[[proxies]]
		name = "udp-8192"
		type = "udp"
		localPort = %d
		remotePort = {{ .%s }}
		`, localRawPort, remoteRaised)

		f.RunProcesses(serverConf, []string{clientConf})
		gomega.Eventually(func(g gomega.Gomega) {
			out, rtErr := fmNetRawUDPRoundTrip(fmt.Sprintf("127.0.0.1:%d", f.PortByName(remoteRaised)), payload4K, 8192, 2*time.Second)
			g.Expect(rtErr).NotTo(gomega.HaveOccurred())
			g.Expect(len(out)).To(gomega.Equal(4096))
			g.Expect(bytes.Equal(out, payload4K)).To(gomega.BeTrue())
		}, 10*time.Second, 150*time.Millisecond).Should(gomega.Succeed())
	})

	// F4 Tier 2.3
	ginkgo.It("T2.3 delivers a 50-packet rapid UDP burst over v2 udp and sudp without loss or corruption", func() {
		localRawPort := fmNetStartRawUDPEcho("127.0.0.1:0", 4096)
		udpRemote := f.AllocPort()
		sudpBind := f.AllocPort()

		serverConf := consts.DefaultServerConfig
		proxyConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "burst"
		transport.wireProtocol = "v2"

		[[proxies]]
		name = "burst-udp"
		type = "udp"
		localPort = %d
		remotePort = %d

		[[proxies]]
		name = "burst-sudp"
		type = "sudp"
		secretKey = "burst-sk"
		localPort = %d
		`, localRawPort, udpRemote, localRawPort)
		visitorConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "burst"
		transport.wireProtocol = "v2"

		[[visitors]]
		name = "burst-sudp-v"
		type = "sudp"
		serverName = "burst-sudp"
		secretKey = "burst-sk"
		bindPort = %d
		`, sudpBind)

		f.RunProcesses(serverConf, []string{proxyConf, visitorConf})

		for _, targetPort := range []int{udpRemote, sudpBind} {
			targetAddr := fmt.Sprintf("127.0.0.1:%d", targetPort)
			// Warm up the UDP/SUDP session before starting the 50-packet burst.
			gomega.Eventually(func(g gomega.Gomega) {
				out, rtErr := fmNetRawUDPRoundTrip(targetAddr, []byte("warmup"), 2048, time.Second)
				g.Expect(rtErr).NotTo(gomega.HaveOccurred())
				g.Expect(string(out)).To(gomega.Equal("warmup"))
			}, 10*time.Second, 150*time.Millisecond).Should(gomega.Succeed())

			raddr, err := net.ResolveUDPAddr("udp", targetAddr)
			framework.ExpectNoError(err)
			conn, err := net.DialUDP("udp", nil, raddr)
			framework.ExpectNoError(err)
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

			buf := make([]byte, 2048)
			for i := range 50 {
				msg := fmt.Sprintf("burst-%d-%02d", targetPort, i)
				_, wErr := conn.Write([]byte(msg))
				framework.ExpectNoError(wErr)
				n, _, rErr := conn.ReadFromUDP(buf)
				framework.ExpectNoError(rErr, "packet %d on port %d", i, targetPort)
				framework.ExpectEqual(string(buf[:n]), msg, "packet %d mismatch on port %d", i, targetPort)
			}
			_ = conn.Close()
		}
	})

	// F4 Tier 2.4
	ginkgo.It("T2.4 rejects sudp serverName and cross-user tenant mismatches cleanly without crashing", func() {
		goodBind := f.AllocPort()
		missingNameBind := f.AllocPort()
		crossUserBind := f.AllocPort()

		serverConf := consts.DefaultServerConfig
		proxyConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "tenantA"
		transport.wireProtocol = "v2"

		[[proxies]]
		name = "sudp-real"
		type = "sudp"
		secretKey = "sk-a"
		localPort = {{ .%s }}
		`, framework.UDPEchoServerPort)

		badNameVisitorConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "tenantA"
		transport.wireProtocol = "v2"

		[[visitors]]
		name = "sudp-missing-name"
		type = "sudp"
		serverName = "does-not-exist"
		secretKey = "sk-a"
		bindPort = %d
		`, missingNameBind)

		crossUserVisitorConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "tenantB"
		transport.wireProtocol = "v1"

		[[visitors]]
		name = "sudp-cross-user"
		type = "sudp"
		serverName = "sudp-real"
		secretKey = "sk-a"
		bindPort = %d
		`, crossUserBind)

		goodVisitorConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "tenantA"
		transport.wireProtocol = "v2"

		[[visitors]]
		name = "sudp-good"
		type = "sudp"
		serverName = "sudp-real"
		secretKey = "sk-a"
		bindPort = %d
		`, goodBind)

		f.RunProcesses(serverConf, []string{proxyConf, badNameVisitorConf, crossUserVisitorConf, goodVisitorConf})

		framework.NewRequestExpect(f).Protocol("udp").Port(missingNameBind).ExpectError(true).Explain("missing serverName").Ensure()
		framework.NewRequestExpect(f).Protocol("udp").Port(crossUserBind).ExpectError(true).Explain("cross-user isolation").Ensure()
		framework.NewRequestExpect(f).Protocol("udp").Port(goodBind).
			Explain("valid sudp visitor remains healthy").
			EnsureEventually(5*time.Second, 150*time.Millisecond)
	})

	// F4 Tier 2.5
	ginkgo.It("T2.5 rejects sudp wrong secretKey cleanly without crashing frps or frpc", func() {
		badBind := f.AllocPort()
		goodBind := f.AllocPort()

		serverConf := consts.DefaultServerConfig
		proxyConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "skuser"
		transport.wireProtocol = "v2"

		[[proxies]]
		name = "sudp-auth"
		type = "sudp"
		secretKey = "correct-secret"
		localPort = {{ .%s }}
		`, framework.UDPEchoServerPort)

		badVisitorConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "skuser"
		transport.wireProtocol = "v2"

		[[visitors]]
		name = "sudp-bad-sk"
		type = "sudp"
		serverName = "sudp-auth"
		secretKey = "wrong-secret"
		bindPort = %d
		`, badBind)

		goodVisitorConf := consts.DefaultClientConfig + fmt.Sprintf(`
		user = "skuser"
		transport.wireProtocol = "v2"

		[[visitors]]
		name = "sudp-good-sk"
		type = "sudp"
		serverName = "sudp-auth"
		secretKey = "correct-secret"
		bindPort = %d
		`, goodBind)

		f.RunProcesses(serverConf, []string{proxyConf, badVisitorConf, goodVisitorConf})

		framework.NewRequestExpect(f).Protocol("udp").Port(badBind).ExpectError(true).Explain("wrong secretKey").Ensure()
		framework.NewRequestExpect(f).Protocol("udp").Port(goodBind).Explain("valid visitor still works").EnsureEventually(5*time.Second, 150*time.Millisecond)
	})
})

var _ = ginkgo.Describe("[Feature: ForkMaintenance-F5-QUIC]", func() {
	f := framework.NewDefaultFramework()

	// F5 Tier 1.1
	ginkgo.It("T1.1 proxies TCP traffic over QUIC transport", func() {
		tcpPort := port.GenName("F5QUICTCP")
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		quicBindPort = {{ .%s }}
		`, consts.PortServerName)
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "quic"

		[[proxies]]
		name = "quic-tcp"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, framework.TCPEchoServerPort, tcpPort)

		f.RunProcesses(serverConf, []string{clientConf})
		framework.NewRequestExpect(f).PortName(tcpPort).Ensure()
	})

	// F5 Tier 1.2
	ginkgo.It("T1.2 proxies UDP over QUIC with quicDatagrams = true and quicDatagrams = false", func() {
		dgPort := port.GenName("F5QUICDG")
		streamPort := port.GenName("F5QUICStream")

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		quicBindPort = {{ .%s }}
		transport.quic.enableDatagrams = true
		`, consts.PortServerName)
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "quic"
		transport.quic.enableDatagrams = true

		[[proxies]]
		name = "quic-udp-dg"
		type = "udp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		quicDatagrams = true

		[[proxies]]
		name = "quic-udp-stream"
		type = "udp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		quicDatagrams = false
		`, framework.UDPEchoServerPort, dgPort, framework.UDPEchoServerPort, streamPort)

		f.RunProcesses(serverConf, []string{clientConf})

		dgReq := framework.NewRequest().UDP().Port(f.PortByName(dgPort))
		gomega.Eventually(func(g gomega.Gomega) {
			resp, err := dgReq.Do()
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(string(resp.Content)).To(gomega.Equal(consts.TestString))
		}, 10*time.Second, 200*time.Millisecond).Should(gomega.Succeed())

		framework.NewRequestExpect(f).Protocol("udp").PortName(streamPort).EnsureEventually(5*time.Second, 150*time.Millisecond)
	})

	// F5 Tier 1.3
	ginkgo.It("T1.3 logs enable0Rtt startup warning once per connector and proxies TCP/UDP traffic", func() {
		tcpPort := port.GenName("F50RTTTCP")
		udpPort := port.GenName("F50RTTUDP")

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		quicBindPort = {{ .%s }}
		transport.quic.enableDatagrams = true
		`, consts.PortServerName)
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "quic"
		transport.quic.enable0Rtt = true

		[[proxies]]
		name = "quic-0rtt-tcp"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}

		[[proxies]]
		name = "quic-0rtt-udp"
		type = "udp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, framework.TCPEchoServerPort, tcpPort, framework.UDPEchoServerPort, udpPort)

		_, clients := f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).PortName(tcpPort).Ensure()
		framework.NewRequestExpect(f).Protocol("udp").PortName(udpPort).EnsureEventually(5*time.Second, 150*time.Millisecond)

		out := clients[0].Output()
		framework.ExpectEqual(
			fmNetCountEnable0RttWarnings(out),
			1,
			"expected exactly 1 enable0Rtt startup warning line in frpc output:\n%s", out,
		)
	})

	// F5 Tier 1.4
	ginkgo.It("T1.4 proxies QUIC traffic without enable0Rtt warning when false or omitted", func() {
		falseTCP := port.GenName("F50RTTFalse")
		omitTCP := port.GenName("F50RTTOmit")

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		quicBindPort = {{ .%s }}
		`, consts.PortServerName)
		clientFalse := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "quic"
		transport.quic.enable0Rtt = false

		[[proxies]]
		name = "quic-0rtt-false"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, framework.TCPEchoServerPort, falseTCP)
		clientOmit := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "quic"

		[[proxies]]
		name = "quic-0rtt-omit"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, framework.TCPEchoServerPort, omitTCP)

		_, clients := f.RunProcesses(serverConf, []string{clientFalse, clientOmit})

		framework.NewRequestExpect(f).PortName(falseTCP).Ensure()
		framework.NewRequestExpect(f).PortName(omitTCP).Ensure()

		framework.ExpectEqual(fmNetCountEnable0RttWarnings(clients[0].Output()), 0, "enable0Rtt=false must not warn")
		framework.ExpectEqual(fmNetCountEnable0RttWarnings(clients[1].Output()), 0, "omitted enable0Rtt must not warn")
	})

	// F5 Tier 1.5
	ginkgo.It("T1.5 logs enable0Rtt warning only once with custom QUIC bounds and 3 proxies", func() {
		p1 := port.GenName("F5MultiP1")
		p2 := port.GenName("F5MultiP2")
		p3 := port.GenName("F5MultiP3")

		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		quicBindPort = {{ .%s }}
		transport.quic.keepalivePeriod = 5
		transport.quic.maxIdleTimeout = 15
		transport.quic.maxIncomingStreams = 1000
		`, consts.PortServerName)
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "quic"
		transport.quic.enable0Rtt = true
		transport.quic.keepalivePeriod = 5
		transport.quic.maxIdleTimeout = 15
		transport.quic.maxIncomingStreams = 1000

		[[proxies]]
		name = "p1"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}

		[[proxies]]
		name = "p2"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}

		[[proxies]]
		name = "p3"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, framework.TCPEchoServerPort, p1,
			framework.TCPEchoServerPort, p2,
			framework.TCPEchoServerPort, p3)

		_, clients := f.RunProcesses(serverConf, []string{clientConf})

		framework.NewRequestExpect(f).PortName(p1).Ensure()
		framework.NewRequestExpect(f).PortName(p2).Ensure()
		framework.NewRequestExpect(f).PortName(p3).Ensure()

		out := clients[0].Output()
		framework.ExpectEqual(
			fmNetCountEnable0RttWarnings(out),
			1,
			"expected exactly 1 enable0Rtt warning across 3 proxies:\n%s", out,
		)
	})

	// F5 Tier 2.1
	ginkgo.It("T2.1 rejects mistyped enableZeroRtt and enable_0rtt under strict frpc verify", func() {
		validPath := f.GenerateConfigFile(`
		serverAddr = "127.0.0.1"
		serverPort = 7000
		transport.protocol = "quic"
		transport.quic.enable0Rtt = true
		`)
		_, validOut, err := f.RunFrpc("verify", "-c", validPath)
		framework.ExpectNoError(err)
		framework.ExpectContainSubstring(validOut, "syntax is ok")

		for _, badField := range []string{"enableZeroRtt", "enable_0rtt"} {
			badPath := f.GenerateConfigFile(fmt.Sprintf(`
			serverAddr = "127.0.0.1"
			serverPort = 7000
			transport.protocol = "quic"
			transport.quic.%s = true
			`, badField))
			p, badOut, err := f.RunFrpc("verify", "-c", badPath)
			framework.ExpectNoError(err)
			fmNetWaitExit(p, 3*time.Second)
			framework.ExpectTrue(!strings.Contains(badOut, "syntax is ok"), "expected %s to fail strict verify, got: %s", badField, badOut)
		}
	})

	// F5 Tier 2.2
	ginkgo.It("T2.2 rejects negative transport ints while defaulting 0 QUIC options cleanly", func() {
		for _, field := range []string{"tcpNotSentLowat", "tcpSendBuffer"} {
			badPath := f.GenerateConfigFile(fmt.Sprintf(`
			serverAddr = "127.0.0.1"
			serverPort = 7000
			transport.protocol = "quic"
			transport.%s = -1
			`, field))
			p, out, err := f.RunFrpc("verify", "-c", badPath)
			framework.ExpectNoError(err)
			fmNetWaitExit(p, 3*time.Second)
			framework.ExpectTrue(!strings.Contains(out, "syntax is ok"), "expected negative %s to fail verify, got: %s", field, out)
		}

		// QUICOptions.Complete() normalizes <= 0 QUIC options to defaults (10, 30, 100000).
		zeroConfPath := f.GenerateConfigFile(`
		serverAddr = "127.0.0.1"
		serverPort = 7000
		transport.protocol = "quic"
		transport.quic.keepalivePeriod = 0
		transport.quic.maxIdleTimeout = 0
		transport.quic.maxIncomingStreams = 0
		`)
		_, zeroOut, err := f.RunFrpc("verify", "-c", zeroConfPath)
		framework.ExpectNoError(err)
		framework.ExpectContainSubstring(zeroOut, "syntax is ok")

		negQuicPath := f.GenerateConfigFile(`
		serverAddr = "127.0.0.1"
		serverPort = 7000
		transport.protocol = "quic"
		transport.quic.keepalivePeriod = -1
		transport.quic.maxIdleTimeout = -1
		transport.quic.maxIncomingStreams = -1
		`)
		_, negQuicOut, err := f.RunFrpc("verify", "-c", negQuicPath)
		framework.ExpectNoError(err)
		framework.ExpectContainSubstring(negQuicOut, "syntax is ok")

		tcpPort := port.GenName("F5ZeroDefaults")
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		quicBindPort = {{ .%s }}
		transport.quic.keepalivePeriod = 0
		transport.quic.maxIdleTimeout = 0
		transport.quic.maxIncomingStreams = 0
		`, consts.PortServerName)
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "quic"
		transport.quic.keepalivePeriod = 0
		transport.quic.maxIdleTimeout = 0
		transport.quic.maxIncomingStreams = 0

		[[proxies]]
		name = "quic-zero"
		type = "tcp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		`, framework.TCPEchoServerPort, tcpPort)

		f.RunProcesses(serverConf, []string{clientConf})
		framework.NewRequestExpect(f).PortName(tcpPort).Ensure()
	})

	// F5 Tier 2.3
	ginkgo.It("T2.3 logs frps quicBindPort = 0 notice and fails QUIC frpc with quicBindPort diagnostic", func() {
		bindPort := f.AllocPort()
		sPath := f.GenerateConfigFile(fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		quicBindPort = 0
		log.level = "trace"
		`, bindPort))
		sp, _, err := f.StartFrps("-c", sPath)
		framework.ExpectNoError(err)
		defer func() { _ = sp.Stop() }()
		framework.ExpectNoError(sp.WaitForOutput("quicBindPort = 0", 1, 5*time.Second))
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second))

		cPath := f.GenerateConfigFile(fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = true
		transport.protocol = "quic"
		transport.dialServerTimeout = 1
		log.level = "trace"
		`, bindPort))
		cp, _, err := f.StartFrpc("-c", cPath)
		framework.ExpectNoError(err)
		fmNetWaitExit(cp, 10*time.Second)

		framework.ExpectContainSubstring(cp.Output(), "quicBindPort")
	})

	// F5 Tier 2.4
	ginkgo.It("T2.4 logs enable0Rtt warning once per connector across frps restart and resumes traffic", func() {
		bindPort := f.AllocPort()
		quicPort := f.AllocPort()
		remotePort := f.AllocPort()

		sPath := f.GenerateConfigFile(fmt.Sprintf(`
		bindAddr = "127.0.0.1"
		bindPort = %d
		quicBindPort = %d
		transport.quic.keepalivePeriod = 1
		transport.quic.maxIdleTimeout = 3
		transport.tcpMuxKeepaliveInterval = 1
		log.level = "trace"
		`, bindPort, quicPort))
		cPath := f.GenerateConfigFile(fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = %d
		loginFailExit = false
		transport.protocol = "quic"
		transport.quic.enable0Rtt = true
		transport.quic.keepalivePeriod = 1
		transport.quic.maxIdleTimeout = 3
		transport.tcpMuxKeepaliveInterval = 1
		log.level = "trace"

		[[proxies]]
		name = "quic-reconn"
		type = "tcp"
		localPort = %d
		remotePort = %d
		`, quicPort, f.PortByName(framework.TCPEchoServerPort), remotePort))

		sp1, _, err := f.StartFrps("-c", sPath)
		framework.ExpectNoError(err)
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second))

		cp, _, err := f.StartFrpc("-c", cPath)
		framework.ExpectNoError(err)
		framework.ExpectNoError(cp.WaitForOutput("[quic-reconn] start proxy success", 1, 10*time.Second))
		framework.NewRequestExpect(f).Port(remotePort).Ensure()
		framework.ExpectEqual(fmNetCountEnable0RttWarnings(cp.Output()), 1, "expected 1 warning on initial connector")

		_ = sp1.Stop()
		fmNetWaitExit(sp1, 3*time.Second)
		framework.ExpectNoError(framework.WaitForTCPUnreachable(fmt.Sprintf("127.0.0.1:%d", remotePort), 50*time.Millisecond, 5*time.Second))

		sp2, _, err := f.StartFrps("-c", sPath)
		framework.ExpectNoError(err)
		defer func() { _ = sp2.Stop() }()
		framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second))

		framework.NewRequestExpect(f).Port(remotePort).EnsureEventually(25*time.Second, 200*time.Millisecond)
		afterReconnectCount := fmNetCountEnable0RttWarnings(cp.Output())
		framework.ExpectTrue(afterReconnectCount >= 2, "expected new connector warning after reconnect, got %d", afterReconnectCount)

		// Opening additional work connections on the active reconnected connector must not repeat the warning.
		for range 5 {
			framework.NewRequestExpect(f).Port(remotePort).Ensure()
		}
		framework.ExpectEqual(fmNetCountEnable0RttWarnings(cp.Output()), afterReconnectCount, "warning count must stay stable on active connector")
	})

	// F5 Tier 2.5
	ginkgo.It("T2.5 validates quicDatagramStrict requires quicDatagrams and drops oversized (>1180B) datagrams", func() {
		badPath := f.GenerateConfigFile(fmt.Sprintf(`
		serverAddr = "127.0.0.1"
		serverPort = 7000
		transport.protocol = "quic"
		transport.quic.enableDatagrams = true

		[[proxies]]
		name = "bad-strict"
		type = "udp"
		localPort = %d
		remotePort = %d
		quicDatagrams = false
		quicDatagramStrict = true
		`, f.PortByName(framework.UDPEchoServerPort), f.AllocPort()))

		p, out, err := f.RunFrpc("verify", "-c", badPath)
		framework.ExpectNoError(err)
		fmNetWaitExit(p, 3*time.Second)
		framework.ExpectTrue(!strings.Contains(out, "syntax is ok"), "expected quicDatagramStrict without quicDatagrams to fail verify, got: %s", out)

		strictPort := port.GenName("F5StrictDrop")
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		quicBindPort = {{ .%s }}
		transport.quic.enableDatagrams = true
		`, consts.PortServerName)
		clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
		transport.protocol = "quic"
		transport.quic.enableDatagrams = true

		[[proxies]]
		name = "udp-strict"
		type = "udp"
		localPort = {{ .%s }}
		remotePort = {{ .%s }}
		quicDatagrams = true
		quicDatagramStrict = true
		`, framework.UDPEchoServerPort, strictPort)

		f.RunProcesses(serverConf, []string{clientConf})

		smallReq := framework.NewRequest().UDP().Port(f.PortByName(strictPort))
		gomega.Eventually(func(g gomega.Gomega) {
			resp, reqErr := smallReq.Do()
			g.Expect(reqErr).NotTo(gomega.HaveOccurred())
			g.Expect(string(resp.Content)).To(gomega.Equal(consts.TestString))
		}, 10*time.Second, 200*time.Millisecond).Should(gomega.Succeed())

		oversized := bytes.Repeat([]byte("Q"), 1200)
		_, dropErr := framework.NewRequest().UDP().Port(f.PortByName(strictPort)).
			Timeout(500 * time.Millisecond).
			Body(oversized).
			Do()
		framework.ExpectTrue(errors.Is(dropErr, os.ErrDeadlineExceeded) || dropErr != nil, "oversized (>1180B) datagram must be dropped under quicDatagramStrict")
	})
})
