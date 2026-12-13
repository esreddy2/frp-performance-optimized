// Copyright 2023 The frp Authors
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

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	toml "github.com/pelletier/go-toml/v2"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/config/v1/validation"
)

const tomlServerContent = `
bindAddr = "127.0.0.1"
kcpBindPort = 7000
quicBindPort = 7001
tcpmuxHTTPConnectPort = 7005
custom404Page = "/abc.html"
transport.tcpKeepalive = 10
`

const yamlServerContent = `
bindAddr: 127.0.0.1
kcpBindPort: 7000
quicBindPort: 7001
tcpmuxHTTPConnectPort: 7005
custom404Page: /abc.html
transport:
  tcpKeepalive: 10
`

const jsonServerContent = `
{
  "bindAddr": "127.0.0.1",
  "kcpBindPort": 7000,
  "quicBindPort": 7001,
  "tcpmuxHTTPConnectPort": 7005,
  "custom404Page": "/abc.html",
  "transport": {
    "tcpKeepalive": 10
  }
}
`

func TestLoadServerConfig(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"toml", tomlServerContent},
		{"yaml", yamlServerContent},
		{"json", jsonServerContent},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require := require.New(t)
			svrCfg := v1.ServerConfig{}
			err := LoadConfigure([]byte(test.content), &svrCfg, true)
			require.NoError(err)
			require.EqualValues("127.0.0.1", svrCfg.BindAddr)
			require.EqualValues(7000, svrCfg.KCPBindPort)
			require.EqualValues(7001, svrCfg.QUICBindPort)
			require.EqualValues(7005, svrCfg.TCPMuxHTTPConnectPort)
			require.EqualValues("/abc.html", svrCfg.Custom404Page)
			require.EqualValues(10, svrCfg.Transport.TCPKeepAlive)
		})
	}
}

// Test that loading in strict mode fails when the config is invalid.
func TestLoadServerConfigStrictMode(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"toml", tomlServerContent},
		{"yaml", yamlServerContent},
		{"json", jsonServerContent},
	}

	for _, strict := range []bool{false, true} {
		for _, test := range tests {
			t.Run(fmt.Sprintf("%s-strict-%t", test.name, strict), func(t *testing.T) {
				require := require.New(t)
				// Break the content with an innocent typo
				brokenContent := strings.Replace(test.content, "bindAddr", "bindAdur", 1)
				svrCfg := v1.ServerConfig{}
				err := LoadConfigure([]byte(brokenContent), &svrCfg, strict)
				if strict {
					require.ErrorContains(err, "bindAdur")
				} else {
					require.NoError(err)
					// BindAddr didn't get parsed because of the typo.
					require.EqualValues("", svrCfg.BindAddr)
				}
			})
		}
	}
}

func TestRenderWithTemplate(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{"toml", tomlServerContent, tomlServerContent},
		{"yaml", yamlServerContent, yamlServerContent},
		{"json", jsonServerContent, jsonServerContent},
		{"template numeric", `key = {{ 123 }}`, "key = 123"},
		{"template string", `key = {{ "xyz" }}`, "key = xyz"},
		{"template quote", `key = {{ printf "%q" "with space" }}`, `key = "with space"`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require := require.New(t)
			got, err := RenderWithTemplate([]byte(test.content), nil)
			require.NoError(err)
			require.EqualValues(test.want, string(got))
		})
	}
}

func TestCustomStructStrictMode(t *testing.T) {
	require := require.New(t)

	proxyStr := `
serverPort = 7000

[[proxies]]
name = "test"
type = "tcp"
remotePort = 6000
`
	clientCfg := v1.ClientConfig{}
	err := LoadConfigure([]byte(proxyStr), &clientCfg, true)
	require.NoError(err)

	proxyStr += `unknown = "unknown"`
	err = LoadConfigure([]byte(proxyStr), &clientCfg, true)
	require.Error(err)

	visitorStr := `
serverPort = 7000

[[visitors]]
name = "test"
type = "stcp"
bindPort = 6000
serverName = "server"
`
	err = LoadConfigure([]byte(visitorStr), &clientCfg, true)
	require.NoError(err)

	visitorStr += `unknown = "unknown"`
	err = LoadConfigure([]byte(visitorStr), &clientCfg, true)
	require.Error(err)

	pluginStr := `
serverPort = 7000

[[proxies]]
name = "test"
type = "tcp"
remotePort = 6000
[proxies.plugin]
type = "unix_domain_socket"
unixPath = "/tmp/uds.sock"
`
	err = LoadConfigure([]byte(pluginStr), &clientCfg, true)
	require.NoError(err)
	pluginStr += `unknown = "unknown"`
	err = LoadConfigure([]byte(pluginStr), &clientCfg, true)
	require.Error(err)
}

func TestLoadClientConfigStrictMode_UnknownPluginField(t *testing.T) {
	require := require.New(t)

	content := `
serverPort = 7000

[[proxies]]
name = "test"
type = "tcp"
localPort = 6000
[proxies.plugin]
type = "http2https"
localAddr = "127.0.0.1:8080"
unknownInPlugin = "value"
`

	clientCfg := v1.ClientConfig{}

	err := LoadConfigure([]byte(content), &clientCfg, false)
	require.NoError(err)

	err = LoadConfigure([]byte(content), &clientCfg, true)
	require.ErrorContains(err, "unknownInPlugin")
}

// TestYAMLMergeInStrictMode tests that YAML merge functionality works
// even in strict mode by properly handling dot-prefixed fields
func TestYAMLMergeInStrictMode(t *testing.T) {
	require := require.New(t)

	yamlContent := `
serverAddr: "127.0.0.1"
serverPort: 7000

.common: &common
  type: stcp
  secretKey: "test-secret"
  localIP: 127.0.0.1
  transport:
    useEncryption: true
    useCompression: true

proxies:
- name: ssh
  localPort: 22
  <<: *common
- name: web
  localPort: 80
  <<: *common
`

	clientCfg := v1.ClientConfig{}
	// This should work in strict mode
	err := LoadConfigure([]byte(yamlContent), &clientCfg, true)
	require.NoError(err)

	// Verify the merge worked correctly
	require.Equal("127.0.0.1", clientCfg.ServerAddr)
	require.Equal(7000, clientCfg.ServerPort)
	require.Len(clientCfg.Proxies, 2)

	// Check first proxy
	sshProxy := clientCfg.Proxies[0].ProxyConfigurer
	require.Equal("ssh", sshProxy.GetBaseConfig().Name)
	require.Equal("stcp", sshProxy.GetBaseConfig().Type)

	// Check second proxy
	webProxy := clientCfg.Proxies[1].ProxyConfigurer
	require.Equal("web", webProxy.GetBaseConfig().Name)
	require.Equal("stcp", webProxy.GetBaseConfig().Type)
}

// TestOptimizedYAMLProcessing tests the optimization logic for YAML processing
func TestOptimizedYAMLProcessing(t *testing.T) {
	require := require.New(t)

	yamlWithDotFields := []byte(`
serverAddr: "127.0.0.1"
.common: &common
  type: stcp
proxies:
- name: test
  <<: *common
`)

	yamlWithoutDotFields := []byte(`
serverAddr: "127.0.0.1"
proxies:
- name: test
  type: tcp
  localPort: 22
`)

	// Test that YAML without dot fields works in strict mode
	clientCfg := v1.ClientConfig{}
	err := LoadConfigure(yamlWithoutDotFields, &clientCfg, true)
	require.NoError(err)
	require.Equal("127.0.0.1", clientCfg.ServerAddr)
	require.Len(clientCfg.Proxies, 1)
	require.Equal("test", clientCfg.Proxies[0].ProxyConfigurer.GetBaseConfig().Name)

	// Test that YAML with dot fields still works in strict mode
	err = LoadConfigure(yamlWithDotFields, &clientCfg, true)
	require.NoError(err)
	require.Equal("127.0.0.1", clientCfg.ServerAddr)
	require.Len(clientCfg.Proxies, 1)
	require.Equal("test", clientCfg.Proxies[0].ProxyConfigurer.GetBaseConfig().Name)
	require.Equal("stcp", clientCfg.Proxies[0].ProxyConfigurer.GetBaseConfig().Type)
}

func TestFilterClientConfigurers_PreserveRawNamesAndNoMutation(t *testing.T) {
	require := require.New(t)

	enabled := true
	proxyCfg := &v1.TCPProxyConfig{}
	proxyCfg.Name = "proxy-raw"
	proxyCfg.Type = "tcp"
	proxyCfg.LocalPort = 10080
	proxyCfg.Enabled = &enabled

	visitorCfg := &v1.XTCPVisitorConfig{}
	visitorCfg.Name = "visitor-raw"
	visitorCfg.Type = "xtcp"
	visitorCfg.ServerName = "server-raw"
	visitorCfg.FallbackTo = "fallback-raw"
	visitorCfg.SecretKey = "secret"
	visitorCfg.BindPort = 10081
	visitorCfg.Enabled = &enabled

	common := &v1.ClientCommonConfig{
		User: "alice",
	}

	proxies, visitors := FilterClientConfigurers(common, []v1.ProxyConfigurer{proxyCfg}, []v1.VisitorConfigurer{visitorCfg})
	require.Len(proxies, 1)
	require.Len(visitors, 1)

	p := proxies[0].GetBaseConfig()
	require.Equal("proxy-raw", p.Name)
	require.Empty(p.LocalIP)

	v := visitors[0].GetBaseConfig()
	require.Equal("visitor-raw", v.Name)
	require.Equal("server-raw", v.ServerName)
	require.Empty(v.BindAddr)

	xtcp := visitors[0].(*v1.XTCPVisitorConfig)
	require.Equal("fallback-raw", xtcp.FallbackTo)
	require.Empty(xtcp.Protocol)
}

func TestCompleteProxyConfigurers_PreserveRawNames(t *testing.T) {
	require := require.New(t)

	enabled := true
	proxyCfg := &v1.TCPProxyConfig{}
	proxyCfg.Name = "proxy-raw"
	proxyCfg.Type = "tcp"
	proxyCfg.LocalPort = 10080
	proxyCfg.Enabled = &enabled

	proxies := CompleteProxyConfigurers([]v1.ProxyConfigurer{proxyCfg})
	require.Len(proxies, 1)

	p := proxies[0].GetBaseConfig()
	require.Equal("proxy-raw", p.Name)
	require.Equal("127.0.0.1", p.LocalIP)
}

func TestCompleteVisitorConfigurers_PreserveRawNames(t *testing.T) {
	require := require.New(t)

	enabled := true
	visitorCfg := &v1.XTCPVisitorConfig{}
	visitorCfg.Name = "visitor-raw"
	visitorCfg.Type = "xtcp"
	visitorCfg.ServerName = "server-raw"
	visitorCfg.FallbackTo = "fallback-raw"
	visitorCfg.SecretKey = "secret"
	visitorCfg.BindPort = 10081
	visitorCfg.Enabled = &enabled

	visitors := CompleteVisitorConfigurers([]v1.VisitorConfigurer{visitorCfg})
	require.Len(visitors, 1)

	v := visitors[0].GetBaseConfig()
	require.Equal("visitor-raw", v.Name)
	require.Equal("server-raw", v.ServerName)
	require.Equal("127.0.0.1", v.BindAddr)

	xtcp := visitors[0].(*v1.XTCPVisitorConfig)
	require.Equal("fallback-raw", xtcp.FallbackTo)
	require.Equal("quic", xtcp.Protocol)
}

func TestCompleteProxyConfigurers_Idempotent(t *testing.T) {
	require := require.New(t)

	proxyCfg := &v1.TCPProxyConfig{}
	proxyCfg.Name = "proxy"
	proxyCfg.Type = "tcp"
	proxyCfg.LocalPort = 10080

	proxies := CompleteProxyConfigurers([]v1.ProxyConfigurer{proxyCfg})
	firstProxyJSON, err := json.Marshal(proxies[0])
	require.NoError(err)

	proxies = CompleteProxyConfigurers(proxies)
	secondProxyJSON, err := json.Marshal(proxies[0])
	require.NoError(err)

	require.Equal(string(firstProxyJSON), string(secondProxyJSON))
}

func TestCompleteVisitorConfigurers_Idempotent(t *testing.T) {
	require := require.New(t)

	visitorCfg := &v1.XTCPVisitorConfig{}
	visitorCfg.Name = "visitor"
	visitorCfg.Type = "xtcp"
	visitorCfg.ServerName = "server"
	visitorCfg.SecretKey = "secret"
	visitorCfg.BindPort = 10081

	visitors := CompleteVisitorConfigurers([]v1.VisitorConfigurer{visitorCfg})
	firstVisitorJSON, err := json.Marshal(visitors[0])
	require.NoError(err)

	visitors = CompleteVisitorConfigurers(visitors)
	secondVisitorJSON, err := json.Marshal(visitors[0])
	require.NoError(err)

	require.Equal(string(firstVisitorJSON), string(secondVisitorJSON))
}

func TestFilterClientConfigurers_FilterByStartAndEnabled(t *testing.T) {
	require := require.New(t)

	enabled := true
	disabled := false

	proxyKeep := &v1.TCPProxyConfig{}
	proxyKeep.Name = "keep"
	proxyKeep.Type = "tcp"
	proxyKeep.LocalPort = 10080
	proxyKeep.Enabled = &enabled

	proxyDropByStart := &v1.TCPProxyConfig{}
	proxyDropByStart.Name = "drop-by-start"
	proxyDropByStart.Type = "tcp"
	proxyDropByStart.LocalPort = 10081
	proxyDropByStart.Enabled = &enabled

	proxyDropByEnabled := &v1.TCPProxyConfig{}
	proxyDropByEnabled.Name = "drop-by-enabled"
	proxyDropByEnabled.Type = "tcp"
	proxyDropByEnabled.LocalPort = 10082
	proxyDropByEnabled.Enabled = &disabled

	common := &v1.ClientCommonConfig{
		Start: []string{"keep"},
	}

	proxies, visitors := FilterClientConfigurers(common, []v1.ProxyConfigurer{
		proxyKeep,
		proxyDropByStart,
		proxyDropByEnabled,
	}, nil)
	require.Len(visitors, 0)
	require.Len(proxies, 1)
	require.Equal("keep", proxies[0].GetBaseConfig().Name)
}

func TestLoadClientConfigResult_DuplicateNames(t *testing.T) {
	tests := []struct {
		name      string
		content   string
		errSubstr string
	}{
		{
			name: "duplicate proxy names",
			content: `
serverAddr = "127.0.0.1"
serverPort = 7000

[[proxies]]
name = "dup"
type = "tcp"
localPort = 22
remotePort = 6000

[[proxies]]
name = "dup"
type = "tcp"
localPort = 3306
remotePort = 6001
`,
			errSubstr: "proxy name [dup] is duplicated",
		},
		{
			name: "duplicate visitor names",
			content: `
serverAddr = "127.0.0.1"
serverPort = 7000

[[visitors]]
name = "dup"
type = "stcp"
serverName = "a"
secretKey = "secret"
bindPort = 9001

[[visitors]]
name = "dup"
type = "stcp"
serverName = "b"
secretKey = "secret"
bindPort = 9002
`,
			errSubstr: "visitor name [dup] is duplicated",
		},
		{
			name: "unique names",
			content: `
serverAddr = "127.0.0.1"
serverPort = 7000

[[proxies]]
name = "p1"
type = "tcp"
localPort = 22
remotePort = 6000

[[proxies]]
name = "p2"
type = "tcp"
localPort = 3306
remotePort = 6001
`,
		},
		{
			name: "same name across proxy and visitor",
			content: `
serverAddr = "127.0.0.1"
serverPort = 7000

[[proxies]]
name = "same"
type = "tcp"
localPort = 22
remotePort = 6000

[[visitors]]
name = "same"
type = "stcp"
serverName = "a"
secretKey = "secret"
bindPort = 9001
`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require := require.New(t)
			path := filepath.Join(t.TempDir(), "frpc.toml")
			require.NoError(os.WriteFile(path, []byte(tc.content), 0o600))

			_, err := LoadClientConfigResult(path, false)
			if tc.errSubstr == "" {
				require.NoError(err)
			} else {
				require.ErrorContains(err, tc.errSubstr)
			}
		})
	}
}

// TestYAMLEdgeCases tests edge cases for YAML parsing, including non-map types
func TestYAMLEdgeCases(t *testing.T) {
	require := require.New(t)

	// Test array at root (should fail for frp config)
	arrayYAML := []byte(`
- item1
- item2
`)
	clientCfg := v1.ClientConfig{}
	err := LoadConfigure(arrayYAML, &clientCfg, true)
	require.Error(err) // Should fail because ClientConfig expects an object

	// Test scalar at root (should fail for frp config)
	scalarYAML := []byte(`"just a string"`)
	err = LoadConfigure(scalarYAML, &clientCfg, true)
	require.Error(err) // Should fail because ClientConfig expects an object

	// Test empty object (should work)
	emptyYAML := []byte(`{}`)
	err = LoadConfigure(emptyYAML, &clientCfg, true)
	require.NoError(err)

	// Test nested structure without dots (should work)
	nestedYAML := []byte(`
serverAddr: "127.0.0.1"
serverPort: 7000
`)
	err = LoadConfigure(nestedYAML, &clientCfg, true)
	require.NoError(err)
	require.Equal("127.0.0.1", clientCfg.ServerAddr)
	require.Equal(7000, clientCfg.ServerPort)
}

func TestTOMLSyntaxErrorWithPosition(t *testing.T) {
	require := require.New(t)

	// TOML with syntax error (unclosed table array header)
	content := `serverAddr = "127.0.0.1"
serverPort = 7000

[[proxies]
name = "test"
`

	clientCfg := v1.ClientConfig{}
	err := LoadConfigure([]byte(content), &clientCfg, false, "toml")
	require.Error(err)
	require.Contains(err.Error(), "toml")
	require.Contains(err.Error(), "line")
	require.Contains(err.Error(), "column")
}

func TestTOMLTypeMismatchErrorWithFieldInfo(t *testing.T) {
	require := require.New(t)

	// TOML with wrong type: proxies should be a table array, not a string
	content := `serverAddr = "127.0.0.1"
serverPort = 7000
proxies = "this should be a table array"
`

	clientCfg := v1.ClientConfig{}
	err := LoadConfigure([]byte(content), &clientCfg, false, "toml")
	require.Error(err)
	// The error should contain field info
	errMsg := err.Error()
	require.Contains(errMsg, "proxies")
	require.NotContains(errMsg, "line")
}

func TestFindFieldLineInContent(t *testing.T) {
	content := []byte(`serverAddr = "127.0.0.1"
serverPort = 7000

[[proxies]]
name = "test"
type = "tcp"
remotePort = 6000
`)

	tests := []struct {
		fieldPath string
		wantLine  int
	}{
		{"serverAddr", 1},
		{"serverPort", 2},
		{"name", 5},
		{"type", 6},
		{"remotePort", 7},
		{"nonexistent", 0},
	}

	for _, tt := range tests {
		t.Run(tt.fieldPath, func(t *testing.T) {
			got := findFieldLineInContent(content, tt.fieldPath)
			require.Equal(t, tt.wantLine, got)
		})
	}
}

func TestFormatDetection(t *testing.T) {
	tests := []struct {
		path   string
		format string
	}{
		{"config.toml", "toml"},
		{"config.TOML", "toml"},
		{"config.yaml", "yaml"},
		{"config.yml", "yaml"},
		{"config.json", "json"},
		{"config.ini", ""},
		{"config", ""},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			require.Equal(t, tt.format, detectFormatFromPath(tt.path))
		})
	}
}

func TestValidTOMLStillWorks(t *testing.T) {
	require := require.New(t)

	// Valid TOML with format hint should work fine
	content := `serverAddr = "127.0.0.1"
serverPort = 7000

[[proxies]]
name = "test"
type = "tcp"
remotePort = 6000
`
	clientCfg := v1.ClientConfig{}
	err := LoadConfigure([]byte(content), &clientCfg, false, "toml")
	require.NoError(err)
	require.Equal("127.0.0.1", clientCfg.ServerAddr)
	require.Equal(7000, clientCfg.ServerPort)
	require.Len(clientCfg.Proxies, 1)
}

func TestGetValuesDynamicEnvironment(t *testing.T) {
	require := require.New(t)

	key := "FRP_DYNAMIC_TEST_VAR_12345"
	val := "dynamic_value_98765"
	t.Setenv(key, val)

	values := GetValues()
	require.NotNil(values)
	require.Equal(val, values.Envs[key])
}

func TestLoadAdditionalClientConfigs_NestedWildcards(t *testing.T) {
	require := require.New(t)

	tmpDir := t.TempDir()
	subDir1 := filepath.Join(tmpDir, "group1")
	subDir2 := filepath.Join(tmpDir, "group2")
	require.NoError(os.MkdirAll(subDir1, 0o755))
	require.NoError(os.MkdirAll(subDir2, 0o755))

	p1 := filepath.Join(subDir1, "p1.toml")
	require.NoError(os.WriteFile(p1, []byte(`
[[proxies]]
name = "proxy-g1"
type = "tcp"
localPort = 8081
remotePort = 9081
`), 0o600))

	p2 := filepath.Join(subDir2, "p2.toml")
	require.NoError(os.WriteFile(p2, []byte(`
[[proxies]]
name = "proxy-g2"
type = "tcp"
localPort = 8082
remotePort = 9082
`), 0o600))

	pattern := filepath.Join(tmpDir, "*", "*.toml")
	proxies, visitors, err := LoadAdditionalClientConfigs([]string{pattern}, false, true)
	require.NoError(err)
	require.Len(proxies, 2)
	require.Empty(visitors)

	names := []string{proxies[0].GetBaseConfig().Name, proxies[1].GetBaseConfig().Name}
	require.Contains(names, "proxy-g1")
	require.Contains(names, "proxy-g2")
}

func TestLoadConfigureYAMLAndJSONParity(t *testing.T) {
	t.Run("server_config_parity", func(t *testing.T) {
		require := require.New(t)

		yamlCfg := `
bindAddr: 127.0.0.1
bindPort: 7000
kcpBindPort: 7001
quicBindPort: 7002
subDomainHost: example.com
custom404Page: /var/www/404.html
detailedErrorsToClient: true
maxPortsPerClient: 10
userConnTimeout: 15
udpPacketSize: 1400
natholeAnalysisDataReserveHours: 48
auth:
  method: token
  additionalScopes:
  - HeartBeats
  - NewWorkConns
  token: secret-token
webServer:
  addr: 127.0.0.1
  port: 7500
  user: admin
  password: secret
  pprofEnable: true
metricsServer:
  addr: 127.0.0.1
  port: 7501
  user: metrics
  password: secret
transport:
  tcpMux: true
  tcpMuxKeepaliveInterval: 25
  tcpKeepalive: 60
  maxPoolCount: 8
  quic:
    keepalivePeriod: 12
    maxIdleTimeout: 45
    maxIncomingStreams: 500
    enableDatagrams: false
    enable0Rtt: true
  tls:
    force: true
    certFile: /etc/frp/server.crt
    keyFile: /etc/frp/server.key
    trustedCaFile: /etc/frp/ca.crt
allowPorts:
- single: 6000
- start: 7000
  end: 7010
httpPlugins:
- name: auth-hook
  addr: 127.0.0.1:9000
  path: /handler
  ops:
  - Login
  - NewProxy
  tlsVerify: false
`
		jsonCfg := `{
  "bindAddr": "127.0.0.1",
  "bindPort": 7000,
  "kcpBindPort": 7001,
  "quicBindPort": 7002,
  "subDomainHost": "example.com",
  "custom404Page": "/var/www/404.html",
  "detailedErrorsToClient": true,
  "maxPortsPerClient": 10,
  "userConnTimeout": 15,
  "udpPacketSize": 1400,
  "natholeAnalysisDataReserveHours": 48,
  "auth": {
    "method": "token",
    "additionalScopes": ["HeartBeats", "NewWorkConns"],
    "token": "secret-token"
  },
  "webServer": {
    "addr": "127.0.0.1",
    "port": 7500,
    "user": "admin",
    "password": "secret",
    "pprofEnable": true
  },
  "metricsServer": {
    "addr": "127.0.0.1",
    "port": 7501,
    "user": "metrics",
    "password": "secret"
  },
  "transport": {
    "tcpMux": true,
    "tcpMuxKeepaliveInterval": 25,
    "tcpKeepalive": 60,
    "maxPoolCount": 8,
    "quic": {
      "keepalivePeriod": 12,
      "maxIdleTimeout": 45,
      "maxIncomingStreams": 500,
      "enableDatagrams": false,
      "enable0Rtt": true
    },
    "tls": {
      "force": true,
      "certFile": "/etc/frp/server.crt",
      "keyFile": "/etc/frp/server.key",
      "trustedCaFile": "/etc/frp/ca.crt"
    }
  },
  "allowPorts": [
    {"single": 6000},
    {"start": 7000, "end": 7010}
  ],
  "httpPlugins": [
    {
      "name": "auth-hook",
      "addr": "127.0.0.1:9000",
      "path": "/handler",
      "ops": ["Login", "NewProxy"],
      "tlsVerify": false
    }
  ]
}`

		var yamlSvr, jsonSvr v1.ServerConfig
		require.NoError(LoadConfigure([]byte(yamlCfg), &yamlSvr, true, "yaml"))
		require.NoError(LoadConfigure([]byte(jsonCfg), &jsonSvr, true, "json"))

		yamlRaw, err := json.Marshal(yamlSvr)
		require.NoError(err)
		jsonRaw, err := json.Marshal(jsonSvr)
		require.NoError(err)
		require.JSONEq(string(jsonRaw), string(yamlRaw))
		require.Equal(yamlRaw, jsonRaw)

		require.NoError(yamlSvr.Complete())
		require.NoError(jsonSvr.Complete())

		yamlCompleted, err := json.Marshal(yamlSvr)
		require.NoError(err)
		jsonCompleted, err := json.Marshal(jsonSvr)
		require.NoError(err)
		require.Equal(yamlCompleted, jsonCompleted)
	})

	t.Run("client_config_parity", func(t *testing.T) {
		require := require.New(t)

		yamlCfg := `
auth:
  method: token
  token: client-secret
user: alice
serverAddr: 127.0.0.1
serverPort: 7000
loginFailExit: false
start:
- web-http
- uds-tcp
- udp-stream
featureGates:
  VirtualNet: true
metadatas:
  env: staging
  region: us-east
transport:
  protocol: quic
  quic:
    keepalivePeriod: 10
    maxIdleTimeout: 30
    enable0Rtt: true
  tls:
    useSystemCa: true
    serverName: frp.example.com
proxies:
- name: uds-tcp
  type: tcp
  remotePort: 6001
  plugin:
    type: unix_domain_socket
    unixPath: /tmp/app.sock
- name: web-http
  type: http
  localIP: 127.0.0.1
  localPort: 8080
  customDomains:
  - app.example.com
  annotations:
    app.kubernetes.io/name: web
    frp.e2e.test/tier: frontend
- name: udp-stream
  type: udp
  localPort: 9000
  remotePort: 9001
  transport:
    bandwidthLimit: 2MB
    bandwidthLimitMode: server
visitors:
- name: vnet-xtcp
  type: xtcp
  serverName: peer-node
  secretKey: xtcp-secret
  bindPort: 9100
  plugin:
    type: virtual_net
    destinationIP: 10.0.0.2
`
		jsonCfg := `{
  "auth": {
    "method": "token",
    "token": "client-secret"
  },
  "user": "alice",
  "serverAddr": "127.0.0.1",
  "serverPort": 7000,
  "loginFailExit": false,
  "start": ["web-http", "uds-tcp", "udp-stream"],
  "featureGates": {
    "VirtualNet": true
  },
  "metadatas": {
    "env": "staging",
    "region": "us-east"
  },
  "transport": {
    "protocol": "quic",
    "quic": {
      "keepalivePeriod": 10,
      "maxIdleTimeout": 30,
      "enable0Rtt": true
    },
    "tls": {
      "useSystemCa": true,
      "serverName": "frp.example.com"
    }
  },
  "proxies": [
    {
      "name": "uds-tcp",
      "type": "tcp",
      "remotePort": 6001,
      "plugin": {
        "type": "unix_domain_socket",
        "unixPath": "/tmp/app.sock"
      }
    },
    {
      "name": "web-http",
      "type": "http",
      "localIP": "127.0.0.1",
      "localPort": 8080,
      "customDomains": ["app.example.com"],
      "annotations": {
        "app.kubernetes.io/name": "web",
        "frp.e2e.test/tier": "frontend"
      }
    },
    {
      "name": "udp-stream",
      "type": "udp",
      "localPort": 9000,
      "remotePort": 9001,
      "transport": {
        "bandwidthLimit": "2MB",
        "bandwidthLimitMode": "server"
      }
    }
  ],
  "visitors": [
    {
      "name": "vnet-xtcp",
      "type": "xtcp",
      "serverName": "peer-node",
      "secretKey": "xtcp-secret",
      "bindPort": 9100,
      "plugin": {
        "type": "virtual_net",
        "destinationIP": "10.0.0.2"
      }
    }
  ]
}`

		var yamlCli, jsonCli v1.ClientConfig
		require.NoError(LoadConfigure([]byte(yamlCfg), &yamlCli, true, "yaml"))
		require.NoError(LoadConfigure([]byte(jsonCfg), &jsonCli, true, "json"))

		yamlRaw, err := json.Marshal(yamlCli)
		require.NoError(err)
		jsonRaw, err := json.Marshal(jsonCli)
		require.NoError(err)
		require.Equal(yamlRaw, jsonRaw)

		require.NoError(yamlCli.Complete())
		require.NoError(jsonCli.Complete())
		for i := range yamlCli.Proxies {
			yamlCli.Proxies[i].Complete()
			jsonCli.Proxies[i].Complete()
		}
		for i := range yamlCli.Visitors {
			yamlCli.Visitors[i].Complete()
			jsonCli.Visitors[i].Complete()
		}

		yamlCompleted, err := json.Marshal(yamlCli)
		require.NoError(err)
		jsonCompleted, err := json.Marshal(jsonCli)
		require.NoError(err)
		require.Equal(yamlCompleted, jsonCompleted)
	})
}

func TestLoadConfigureYAMLAndJSONStrictUnknownFields(t *testing.T) {
	serverCases := []struct {
		name      string
		yamlBody  string
		jsonBody  string
		errSubstr string
	}{
		{
			name:      "top_level_unknown",
			yamlBody:  "bindAddr: 127.0.0.1\nunknownTop: true\n",
			jsonBody:  `{"bindAddr":"127.0.0.1","unknownTop":true}`,
			errSubstr: "unknownTop",
		},
		{
			name:      "transport_unknown",
			yamlBody:  "bindPort: 7000\ntransport:\n  unknownTransport: 123\n",
			jsonBody:  `{"bindPort":7000,"transport":{"unknownTransport":123}}`,
			errSubstr: "unknownTransport",
		},
		{
			name:      "webServer_unknown",
			yamlBody:  "webServer:\n  port: 7500\n  unknownWeb: x\n",
			jsonBody:  `{"webServer":{"port":7500,"unknownWeb":"x"}}`,
			errSubstr: "unknownWeb",
		},
		{
			name:      "metricsServer_unknown",
			yamlBody:  "metricsServer:\n  port: 7501\n  unknownMetrics: x\n",
			jsonBody:  `{"metricsServer":{"port":7501,"unknownMetrics":"x"}}`,
			errSubstr: "unknownMetrics",
		},
		{
			name:      "httpPlugins_unknown",
			yamlBody:  "httpPlugins:\n- name: p1\n  addr: 127.0.0.1:9000\n  path: /h\n  ops: [Login]\n  unknownPlugin: 1\n",
			jsonBody:  `{"httpPlugins":[{"name":"p1","addr":"127.0.0.1:9000","path":"/h","ops":["Login"],"unknownPlugin":1}]}`,
			errSubstr: "unknownPlugin",
		},
	}

	for _, tc := range serverCases {
		for _, format := range []struct {
			name string
			body string
		}{
			{"yaml", tc.yamlBody},
			{"json", tc.jsonBody},
		} {
			t.Run("server/"+tc.name+"/"+format.name, func(t *testing.T) {
				var nonStrictCfg v1.ServerConfig
				require.NoError(t, LoadConfigure([]byte(format.body), &nonStrictCfg, false, format.name))

				var strictCfg v1.ServerConfig
				err := LoadConfigure([]byte(format.body), &strictCfg, true, format.name)
				require.ErrorContains(t, err, tc.errSubstr)
			})
		}
	}

	clientCases := []struct {
		name      string
		yamlBody  string
		jsonBody  string
		errSubstr string
	}{
		{
			name:      "top_level_unknown",
			yamlBody:  "serverPort: 7000\nunknownTop: true\n",
			jsonBody:  `{"serverPort":7000,"unknownTop":true}`,
			errSubstr: "unknownTop",
		},
		{
			name:      "transport_unknown",
			yamlBody:  "serverPort: 7000\ntransport:\n  unknownTransport: 1\n",
			jsonBody:  `{"serverPort":7000,"transport":{"unknownTransport":1}}`,
			errSubstr: "unknownTransport",
		},
		{
			name:      "transport_tls_unknown",
			yamlBody:  "serverPort: 7000\ntransport:\n  tls:\n    unknownTLS: true\n",
			jsonBody:  `{"serverPort":7000,"transport":{"tls":{"unknownTLS":true}}}`,
			errSubstr: "unknownTLS",
		},
		{
			name:      "proxy_unknown",
			yamlBody:  "serverPort: 7000\nproxies:\n- name: p1\n  type: tcp\n  localPort: 22\n  unknownProxy: 1\n",
			jsonBody:  `{"serverPort":7000,"proxies":[{"name":"p1","type":"tcp","localPort":22,"unknownProxy":1}]}`,
			errSubstr: "unknownProxy",
		},
		{
			name:      "proxy_plugin_unknown",
			yamlBody:  "serverPort: 7000\nproxies:\n- name: p1\n  type: tcp\n  plugin:\n    type: unix_domain_socket\n    unixPath: /tmp/s\n    unknownProxyPlugin: 1\n",
			jsonBody:  `{"serverPort":7000,"proxies":[{"name":"p1","type":"tcp","plugin":{"type":"unix_domain_socket","unixPath":"/tmp/s","unknownProxyPlugin":1}}]}`,
			errSubstr: "unknownProxyPlugin",
		},
		{
			name:      "visitor_unknown",
			yamlBody:  "serverPort: 7000\nvisitors:\n- name: v1\n  type: stcp\n  serverName: s1\n  bindPort: 9000\n  unknownVisitor: 1\n",
			jsonBody:  `{"serverPort":7000,"visitors":[{"name":"v1","type":"stcp","serverName":"s1","bindPort":9000,"unknownVisitor":1}]}`,
			errSubstr: "unknownVisitor",
		},
		{
			name: "visitor_plugin_unknown",
			yamlBody: "serverPort: 7000\nvisitors:\n- name: v1\n  type: xtcp\n  serverName: s1\n  bindPort: 9000\n" +
				"  plugin:\n    type: virtual_net\n    destinationIP: 10.0.0.2\n    unknownVisitorPlugin: 1\n",
			jsonBody: `{"serverPort":7000,"visitors":[{"name":"v1","type":"xtcp","serverName":"s1","bindPort":9000,` +
				`"plugin":{"type":"virtual_net","destinationIP":"10.0.0.2","unknownVisitorPlugin":1}}]}`,
			errSubstr: "unknownVisitorPlugin",
		},
	}

	for _, tc := range clientCases {
		for _, format := range []struct {
			name string
			body string
		}{
			{"yaml", tc.yamlBody},
			{"json", tc.jsonBody},
		} {
			t.Run("client/"+tc.name+"/"+format.name, func(t *testing.T) {
				var nonStrictCfg v1.ClientConfig
				require.NoError(t, LoadConfigure([]byte(format.body), &nonStrictCfg, false, format.name))

				var strictCfg v1.ClientConfig
				err := LoadConfigure([]byte(format.body), &strictCfg, true, format.name)
				require.ErrorContains(t, err, tc.errSubstr)
			})
		}
	}
}

func TestYAMLDotFieldsAndMergeStrictParity(t *testing.T) {
	t.Run("unknown_field_via_yaml_merge_anchor_rejected_in_strict", func(t *testing.T) {
		yamlWithUnknownAnchor := `
serverPort: 7000
.common: &common
  type: tcp
  localPort: 22
  bogusMergedField: oops
proxies:
- name: ssh
  <<: *common
`
		var nonStrict v1.ClientConfig
		require.NoError(t, LoadConfigure([]byte(yamlWithUnknownAnchor), &nonStrict, false, "yaml"))
		require.Len(t, nonStrict.Proxies, 1)

		var strict v1.ClientConfig
		err := LoadConfigure([]byte(yamlWithUnknownAnchor), &strict, true, "yaml")
		require.ErrorContains(t, err, "bogusMergedField")
	})

	t.Run("unknown_visitor_field_via_yaml_merge_anchor_rejected_in_strict", func(t *testing.T) {
		yamlVisitorAnchor := `
serverPort: 7000
.vcommon: &vcommon
  type: stcp
  serverName: srv
  bogusVisitorMerged: 42
visitors:
- name: v1
  bindPort: 9001
  <<: *vcommon
`
		var nonStrict v1.ClientConfig
		require.NoError(t, LoadConfigure([]byte(yamlVisitorAnchor), &nonStrict, false, "yaml"))

		var strict v1.ClientConfig
		err := LoadConfigure([]byte(yamlVisitorAnchor), &strict, true, "yaml")
		require.ErrorContains(t, err, "bogusVisitorMerged")
	})

	t.Run("nested_dot_keys_in_map_vs_struct", func(t *testing.T) {
		validDotInMap := `
serverPort: 7000
metadatas:
  .meta: keep
`
		var cfg v1.ClientConfig
		require.NoError(t, LoadConfigure([]byte(validDotInMap), &cfg, true, "yaml"))
		require.Equal(t, "keep", cfg.Metadatas[".meta"])

		invalidDotInStruct := `
serverPort: 7000
transport:
  .extra: 1
`
		var badCfg v1.ClientConfig
		err := LoadConfigure([]byte(invalidDotInStruct), &badCfg, true, "yaml")
		require.ErrorContains(t, err, ".extra")
	})

	t.Run("load_configure_from_file_yaml_yml_json_template_parity", func(t *testing.T) {
		t.Setenv("FRP_TEST_PARITY_ADDR", "10.20.30.40")
		dir := t.TempDir()

		yamlBody := "serverAddr: {{ .Envs.FRP_TEST_PARITY_ADDR }}\nserverPort: 7000\n"
		jsonBody := `{"serverAddr":"{{ .Envs.FRP_TEST_PARITY_ADDR }}","serverPort":7000}`

		files := []struct {
			filename string
			content  string
		}{
			{"frpc.yaml", yamlBody},
			{"frpc.yml", yamlBody},
			{"frpc.json", jsonBody},
		}

		var baseline []byte
		for i, f := range files {
			path := filepath.Join(dir, f.filename)
			require.NoError(t, os.WriteFile(path, []byte(f.content), 0o600))

			var cfg v1.ClientConfig
			require.NoError(t, LoadConfigureFromFile(path, &cfg, true))
			require.Equal(t, "10.20.30.40", cfg.ServerAddr)
			require.Equal(t, 7000, cfg.ServerPort)

			encoded, err := json.Marshal(cfg)
			require.NoError(t, err)
			if i == 0 {
				baseline = encoded
			} else {
				require.Equal(t, baseline, encoded)
			}
		}
	})
}

func TestYAMLScalarAndQuotingParity(t *testing.T) {
	t.Run("server_scalars_and_allowPorts", func(t *testing.T) {
		yamlCfg := `
bindPort: 7000
custom404Page: "0123"
detailedErrorsToClient: false
allowPorts:
- single: 6000
- start: 6100
  end: 6105
`
		jsonCfg := `{
  "bindPort": 7000,
  "custom404Page": "0123",
  "detailedErrorsToClient": false,
  "allowPorts": [
    {"single": 6000},
    {"start": 6100, "end": 6105}
  ]
}`
		var ySvr, jSvr v1.ServerConfig
		require.NoError(t, LoadConfigure([]byte(yamlCfg), &ySvr, true, "yaml"))
		require.NoError(t, LoadConfigure([]byte(jsonCfg), &jSvr, true, "json"))

		yBytes, err := json.Marshal(ySvr)
		require.NoError(t, err)
		jBytes, err := json.Marshal(jSvr)
		require.NoError(t, err)
		require.Equal(t, jBytes, yBytes)
		require.Equal(t, "0123", ySvr.Custom404Page)
		require.NotNil(t, ySvr.DetailedErrorsToClient)
		require.False(t, *ySvr.DetailedErrorsToClient)
	})

	t.Run("client_scalars_booleans_and_empty_annotations", func(t *testing.T) {
		yamlCfg := `
serverPort: 7000
transport:
  quic:
    enable0Rtt: false
  tls:
    useSystemCa: true
proxies:
- name: p-empty-map
  type: tcp
  localPort: 22
  transport:
    bandwidthLimit: 2MB
  annotations: {}
- name: p-null-map
  type: tcp
  localPort: 23
  annotations: null
`
		jsonCfg := `{
  "serverPort": 7000,
  "transport": {
    "quic": {"enable0Rtt": false},
    "tls": {"useSystemCa": true}
  },
  "proxies": [
    {
      "name": "p-empty-map",
      "type": "tcp",
      "localPort": 22,
      "transport": {"bandwidthLimit": "2MB"},
      "annotations": {}
    },
    {
      "name": "p-null-map",
      "type": "tcp",
      "localPort": 23,
      "annotations": null
    }
  ]
}`
		var yCli, jCli v1.ClientConfig
		require.NoError(t, LoadConfigure([]byte(yamlCfg), &yCli, true, "yaml"))
		require.NoError(t, LoadConfigure([]byte(jsonCfg), &jCli, true, "json"))

		yBytes, err := json.Marshal(yCli)
		require.NoError(t, err)
		jBytes, err := json.Marshal(jCli)
		require.NoError(t, err)
		require.Equal(t, jBytes, yBytes)
	})
}

func TestLoadConfigureYAMLAndJSONAnnotationQualifiedNames(t *testing.T) {
	prefix253 := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	require.Len(t, prefix253, 253)
	prefix254 := prefix253 + "x"
	require.Len(t, prefix254, 254)
	name63 := strings.Repeat("n", 63)
	name64 := strings.Repeat("n", 64)

	validKeys := []string{
		"Example.COM/MyName",
		"app.kubernetes.io/name",
		"example.com/" + name63,
		prefix253 + "/k",
	}

	for _, key := range validKeys {
		t.Run("valid/"+key, func(t *testing.T) {
			yamlCfg := fmt.Sprintf("serverPort: 7000\nproxies:\n- name: p1\n  type: tcp\n  localPort: 22\n  annotations:\n    %q: ok\n", key)
			jsonCfg := fmt.Sprintf(`{"serverPort":7000,"proxies":[{"name":"p1","type":"tcp","localPort":22,"annotations":{%q:"ok"}}]}`, key)

			svr := &v1.ServerConfig{}
			for _, f := range []struct {
				ext string
				raw string
			}{{"yaml", yamlCfg}, {"json", jsonCfg}} {
				var cli v1.ClientConfig
				require.NoError(t, LoadConfigure([]byte(f.raw), &cli, true, f.ext))
				require.Len(t, cli.Proxies, 1)
				cli.Proxies[0].Complete()
				require.NoError(t, validation.ValidateProxyConfigurerForClient(cli.Proxies[0].ProxyConfigurer, ""))
				require.NoError(t, validation.ValidateProxyConfigurerForServer(cli.Proxies[0].ProxyConfigurer, svr))
			}
		})
	}

	invalidKeys := []string{
		"bad key",
		"example.com/",
		"/key",
		"a/b/c",
		"-bad.com/k",
		name64,
		prefix254 + "/k",
	}

	for _, key := range invalidKeys {
		t.Run("invalid/"+key, func(t *testing.T) {
			yamlCfg := fmt.Sprintf("serverPort: 7000\nproxies:\n- name: p1\n  type: tcp\n  localPort: 22\n  annotations:\n    %q: bad\n", key)
			jsonCfg := fmt.Sprintf(`{"serverPort":7000,"proxies":[{"name":"p1","type":"tcp","localPort":22,"annotations":{%q:"bad"}}]}`, key)

			svr := &v1.ServerConfig{}
			var yamlClientErr, jsonClientErr, yamlServerErr, jsonServerErr error

			var yCli, jCli v1.ClientConfig
			require.NoError(t, LoadConfigure([]byte(yamlCfg), &yCli, true, "yaml"))
			require.NoError(t, LoadConfigure([]byte(jsonCfg), &jCli, true, "json"))

			yCli.Proxies[0].Complete()
			jCli.Proxies[0].Complete()

			yamlClientErr = validation.ValidateProxyConfigurerForClient(yCli.Proxies[0].ProxyConfigurer, "")
			jsonClientErr = validation.ValidateProxyConfigurerForClient(jCli.Proxies[0].ProxyConfigurer, "")
			yamlServerErr = validation.ValidateProxyConfigurerForServer(yCli.Proxies[0].ProxyConfigurer, svr)
			jsonServerErr = validation.ValidateProxyConfigurerForServer(jCli.Proxies[0].ProxyConfigurer, svr)

			wantPrefix := fmt.Sprintf("annotation key %s is invalid", key)
			require.ErrorContains(t, yamlClientErr, wantPrefix)
			require.ErrorContains(t, jsonClientErr, wantPrefix)
			require.ErrorContains(t, yamlServerErr, wantPrefix)
			require.ErrorContains(t, jsonServerErr, wantPrefix)
			require.Equal(t, yamlClientErr.Error(), jsonClientErr.Error())
			require.Equal(t, yamlServerErr.Error(), jsonServerErr.Error())
		})
	}
}

func TestTOMLEnable0RttDecodingVariants(t *testing.T) {
	t.Run("accepts enable0Rtt and enable0RTT case-insensitively", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			toml string
		}{
			{
				name: "canonical camelCase enable0Rtt",
				toml: "serverPort = 7000\ntransport.protocol = \"quic\"\ntransport.quic.enable0Rtt = true\n",
			},
			{
				name: "uppercase enable0RTT",
				toml: "serverPort = 7000\ntransport.protocol = \"quic\"\ntransport.quic.enable0RTT = true\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var cfg v1.ClientConfig
				require.NoError(t, LoadConfigure([]byte(tc.toml), &cfg, true, "toml"))
				require.NotNil(t, cfg.Transport.QUIC.Enable0RTT)
				require.True(t, *cfg.Transport.QUIC.Enable0RTT)
			})
		}
	})

	t.Run("rejects unknown 0rtt spelling variants under strict=true", func(t *testing.T) {
		for _, key := range []string{"enableZeroRtt", "enable_0rtt"} {
			t.Run(key, func(t *testing.T) {
				raw := fmt.Sprintf("serverPort = 7000\ntransport.protocol = \"quic\"\ntransport.quic.%s = true\n", key)
				var cfg v1.ClientConfig
				err := LoadConfigure([]byte(raw), &cfg, true, "toml")
				require.ErrorContains(t, err, "unknown field")
			})
		}
	})
}

func TestLoadAdditionalClientConfigsAndFormatTOMLError(t *testing.T) {
	t.Run("missing path returns empty without error", func(t *testing.T) {
		dir := t.TempDir()
		proxies, visitors, err := LoadAdditionalClientConfigs([]string{filepath.Join(dir, "nonexistent-*.toml")}, false, true)
		require.NoError(t, err)
		require.Empty(t, proxies)
		require.Empty(t, visitors)
	})

	t.Run("invalid glob syntax returns error", func(t *testing.T) {
		_, _, err := LoadAdditionalClientConfigs([]string{"["}, false, true)
		require.Error(t, err)
	})

	t.Run("glob with invalid config returns error", func(t *testing.T) {
		dir := t.TempDir()
		badFile := filepath.Join(dir, "bad.toml")
		require.NoError(t, os.WriteFile(badFile, []byte("[[proxies]]\nunknownField = 1\n"), 0o600))

		_, _, err := LoadAdditionalClientConfigs([]string{filepath.Join(dir, "*.toml")}, false, true)
		require.ErrorContains(t, err, "load additional config from")
	})

	t.Run("directory entry is skipped and glob with valid proxy and visitor succeeds", func(t *testing.T) {
		dir := t.TempDir()
		goodFile := filepath.Join(dir, "good.toml")
		require.NoError(t, os.WriteFile(goodFile, []byte(`
[[proxies]]
name = "p-inc"
type = "tcp"
localPort = 22

[[visitors]]
name = "v-inc"
type = "stcp"
serverName = "s1"
bindPort = 6000
`), 0o600))

		// Passing a directory path directly skips the directory entry without error.
		pDir, vDir, err := LoadAdditionalClientConfigs([]string{dir}, false, true)
		require.NoError(t, err)
		require.Empty(t, pDir)
		require.Empty(t, vDir)

		proxies, visitors, err := LoadAdditionalClientConfigs([]string{filepath.Join(dir, "*.toml")}, false, true)
		require.NoError(t, err)
		require.Len(t, proxies, 1)
		require.Len(t, visitors, 1)
	})

	t.Run("formatTOMLError handles DecodeError, StrictMissingError, and generic error", func(t *testing.T) {
		var dst map[string]any
		err := LoadConfigure([]byte("invalid = [1, 2\n"), &dst, true, "toml")
		require.ErrorContains(t, err, "toml: line")

		type strictStruct struct {
			Known string `toml:"known"`
		}
		var s strictStruct
		dec := toml.NewDecoder(strings.NewReader("unknown = 1\n"))
		dec.DisallowUnknownFields()
		strictErr := dec.Decode(&s)
		require.Error(t, strictErr)
		var sme *toml.StrictMissingError
		require.ErrorAs(t, strictErr, &sme)
		require.ErrorContains(t, formatTOMLError(strictErr), "toml: line 1, column 1")

		generic := errors.New("generic toml failure")
		require.Equal(t, generic, formatTOMLError(generic))
	})
}
