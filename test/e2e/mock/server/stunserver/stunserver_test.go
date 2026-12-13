package stunserver

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fatedier/golib/net/stun"
	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/nathole"
)

func buildRawBindingRequest(txID [stunTransactionIDSize]byte, attrs []byte) []byte {
	pkt := make([]byte, stunHeaderSize+len(attrs))
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(attrs)))
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:stunHeaderSize], txID[:])
	copy(pkt[stunHeaderSize:], attrs)
	return pkt
}

type decodedAttr struct {
	typ uint16
	val []byte
}

func parseRawResponse(t *testing.T, pkt []byte) (uint16, [stunTransactionIDSize]byte, map[uint16]decodedAttr) {
	t.Helper()
	require.GreaterOrEqual(t, len(pkt), stunHeaderSize)

	msgType := binary.BigEndian.Uint16(pkt[0:2])
	declaredLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	cookie := binary.BigEndian.Uint32(pkt[4:8])
	require.Equal(t, stunMagicCookie, cookie)
	require.Zero(t, declaredLen%stunAttrAlignment)
	require.Equal(t, stunHeaderSize+declaredLen, len(pkt))

	var txID [stunTransactionIDSize]byte
	copy(txID[:], pkt[8:stunHeaderSize])

	attrs := make(map[uint16]decodedAttr)
	body := pkt[stunHeaderSize:]
	for offset := 0; offset < len(body); {
		require.LessOrEqual(t, offset+stunAttrHeaderSize, len(body))
		typ := binary.BigEndian.Uint16(body[offset : offset+2])
		valLen := int(binary.BigEndian.Uint16(body[offset+2 : offset+4]))
		paddedLen := (valLen + stunAttrAlignment - 1) &^ (stunAttrAlignment - 1)
		require.LessOrEqual(t, offset+stunAttrHeaderSize+paddedLen, len(body))

		val := make([]byte, valLen)
		copy(val, body[offset+stunAttrHeaderSize:offset+stunAttrHeaderSize+valLen])
		attrs[typ] = decodedAttr{typ: typ, val: val}
		offset += stunAttrHeaderSize + paddedLen
	}

	return msgType, txID, attrs
}

func decodeRawAddressAttr(t *testing.T, val []byte, txID [stunTransactionIDSize]byte, xor bool) (net.IP, int) {
	t.Helper()
	require.GreaterOrEqual(t, len(val), 4)
	require.Equal(t, byte(0x00), val[0])

	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4])
	if xor {
		port ^= uint16(stunMagicCookie >> 16)
	}

	var ipLen int
	switch family {
	case stunAddrFamilyIPv4:
		ipLen = net.IPv4len
	case stunAddrFamilyIPv6:
		ipLen = net.IPv6len
	default:
		t.Fatalf("unexpected STUN address family: 0x%02x", family)
	}
	require.Equal(t, 4+ipLen, len(val))

	ipBytes := make([]byte, ipLen)
	copy(ipBytes, val[4:])
	if xor {
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
		copy(mask[4:16], txID[:])
		for i := range ipBytes {
			ipBytes[i] ^= mask[i]
		}
	}
	return net.IP(ipBytes), int(port)
}

func TestSTUNServerWireFormatIPv4(t *testing.T) {
	s := New(WithBindAddr("127.0.0.1"), WithBindPort(0), WithAlternatePort(0))
	require.NoError(t, s.Run())
	defer func() { require.NoError(t, s.Close()) }()

	require.Equal(t, "127.0.0.1", s.BindAddr())
	require.Positive(t, s.BindPort())
	require.Positive(t, s.AlternatePort())
	require.NotEqual(t, s.BindPort(), s.AlternatePort())
	require.Equal(t, fmt.Sprintf("127.0.0.1:%d", s.AlternatePort()), s.OtherAddr())

	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	defer func() { _ = clientConn.Close() }()
	clientAddr := clientConn.LocalAddr().(*net.UDPAddr)

	// Query primary socket: expect XOR-MAPPED-ADDRESS (XORed) + OTHER-ADDRESS (un-XORed).
	txID1 := [stunTransactionIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	req1 := buildRawBindingRequest(txID1, nil)
	primaryAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: s.BindPort()}
	_, err = clientConn.WriteToUDP(req1, primaryAddr)
	require.NoError(t, err)

	buf := make([]byte, 1024)
	require.NoError(t, clientConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	n, srcAddr, err := clientConn.ReadFromUDP(buf)
	require.NoError(t, err)
	require.Equal(t, primaryAddr.Port, srcAddr.Port)
	require.True(t, primaryAddr.IP.Equal(srcAddr.IP))

	msgType, respTxID, attrs := parseRawResponse(t, buf[:n])
	require.Equal(t, stunBindingSuccess, msgType)
	require.Equal(t, txID1, respTxID)

	xorMapped, ok := attrs[stunAttrXORMappedAddress]
	require.True(t, ok, "primary response must contain XOR-MAPPED-ADDRESS")
	require.Len(t, xorMapped.val, 8)
	mappedIP, mappedPort := decodeRawAddressAttr(t, xorMapped.val, txID1, true)
	require.True(t, clientAddr.IP.Equal(mappedIP))
	require.Equal(t, clientAddr.Port, mappedPort)

	otherAttr, ok := attrs[stunAttrOtherAddress]
	require.True(t, ok, "primary response must contain OTHER-ADDRESS")
	require.Len(t, otherAttr.val, 8)
	otherIP, otherPort := decodeRawAddressAttr(t, otherAttr.val, txID1, false)
	require.True(t, net.ParseIP("127.0.0.1").Equal(otherIP))
	require.Equal(t, s.AlternatePort(), otherPort)

	// Query alternate socket: expect XOR-MAPPED-ADDRESS and NO OTHER-ADDRESS.
	txID2 := [stunTransactionIDSize]byte{12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	req2 := buildRawBindingRequest(txID2, nil)
	altAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: s.AlternatePort()}
	_, err = clientConn.WriteToUDP(req2, altAddr)
	require.NoError(t, err)

	require.NoError(t, clientConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	n, srcAddr, err = clientConn.ReadFromUDP(buf)
	require.NoError(t, err)
	require.Equal(t, altAddr.Port, srcAddr.Port)
	require.True(t, altAddr.IP.Equal(srcAddr.IP))

	msgType, respTxID, attrs = parseRawResponse(t, buf[:n])
	require.Equal(t, stunBindingSuccess, msgType)
	require.Equal(t, txID2, respTxID)

	xorMapped2, ok := attrs[stunAttrXORMappedAddress]
	require.True(t, ok, "alternate response must contain XOR-MAPPED-ADDRESS")
	mappedIP2, mappedPort2 := decodeRawAddressAttr(t, xorMapped2.val, txID2, true)
	require.True(t, clientAddr.IP.Equal(mappedIP2))
	require.Equal(t, clientAddr.Port, mappedPort2)

	_, hasOther := attrs[stunAttrOtherAddress]
	require.False(t, hasOther, "alternate response must omit OTHER-ADDRESS")
}

func TestSTUNServerWireFormatIPv6AndNathole(t *testing.T) {
	probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("IPv6 loopback UDP not available on host: %v", err)
	}
	_ = probe.Close()

	s := New(WithBindAddr("::1"), WithBindPort(0), WithAlternatePort(0))
	require.NoError(t, s.Run())
	defer func() { require.NoError(t, s.Close()) }()

	require.Equal(t, "::1", s.BindAddr())
	require.Positive(t, s.BindPort())
	require.Positive(t, s.AlternatePort())
	require.NotEqual(t, s.BindPort(), s.AlternatePort())
	require.Equal(t, fmt.Sprintf("[::1]:%d", s.AlternatePort()), s.OtherAddr())

	clientConn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	require.NoError(t, err)
	defer func() { _ = clientConn.Close() }()
	clientAddr := clientConn.LocalAddr().(*net.UDPAddr)

	txID := [stunTransactionIDSize]byte{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8}
	req := buildRawBindingRequest(txID, nil)
	primaryAddr := &net.UDPAddr{IP: net.IPv6loopback, Port: s.BindPort()}
	_, err = clientConn.WriteToUDP(req, primaryAddr)
	require.NoError(t, err)

	buf := make([]byte, 1024)
	require.NoError(t, clientConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	n, _, err := clientConn.ReadFromUDP(buf)
	require.NoError(t, err)

	msgType, respTxID, attrs := parseRawResponse(t, buf[:n])
	require.Equal(t, stunBindingSuccess, msgType)
	require.Equal(t, txID, respTxID)

	xorMapped, ok := attrs[stunAttrXORMappedAddress]
	require.True(t, ok)
	require.Len(t, xorMapped.val, 20)
	mappedIP, mappedPort := decodeRawAddressAttr(t, xorMapped.val, txID, true)
	require.True(t, clientAddr.IP.Equal(mappedIP))
	require.Equal(t, clientAddr.Port, mappedPort)

	otherAttr, ok := attrs[stunAttrOtherAddress]
	require.True(t, ok)
	require.Len(t, otherAttr.val, 20)
	otherIP, otherPort := decodeRawAddressAttr(t, otherAttr.val, txID, false)
	require.True(t, net.IPv6loopback.Equal(otherIP))
	require.Equal(t, s.AlternatePort(), otherPort)

	// Verify nathole.Discover and nathole.Prepare over IPv6.
	serverAddr := fmt.Sprintf("[::1]:%d", s.BindPort())
	addrs, localAddr, err := nathole.Discover([]string{serverAddr}, "")
	require.NoError(t, err)
	require.Len(t, addrs, 2)
	localUDP := localAddr.(*net.UDPAddr)
	expectedAddr := fmt.Sprintf("[::1]:%d", localUDP.Port)
	require.Equal(t, []string{expectedAddr, expectedAddr}, addrs)

	prep, err := nathole.Prepare([]string{serverAddr}, nathole.PrepareOptions{})
	require.NoError(t, err)
	defer func() { _ = prep.ListenConn.Close() }()
	require.Len(t, prep.Addrs, 2)
	require.Equal(t, nathole.EasyNAT, prep.NatType)
	require.Equal(t, nathole.BehaviorNoChange, prep.Behavior)
}

func TestSTUNServerRequestWithPaddedAttributes(t *testing.T) {
	s := New(WithBindAddr("127.0.0.1"), WithBindPort(0), WithAlternatePort(0))
	require.NoError(t, s.Run())
	defer func() { require.NoError(t, s.Close()) }()

	// SOFTWARE (0x8022) attribute with 5-byte value -> padded to 8 bytes (12 bytes total TLV).
	attrVal := []byte("frp-e")
	attr := make([]byte, stunAttrHeaderSize+8)
	binary.BigEndian.PutUint16(attr[0:2], 0x8022)
	binary.BigEndian.PutUint16(attr[2:4], uint16(len(attrVal)))
	copy(attr[4:], attrVal)

	txID := [stunTransactionIDSize]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2}
	req := buildRawBindingRequest(txID, attr)

	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	defer func() { _ = clientConn.Close() }()

	_, err = clientConn.WriteToUDP(req, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: s.BindPort()})
	require.NoError(t, err)

	buf := make([]byte, 1024)
	require.NoError(t, clientConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	n, _, err := clientConn.ReadFromUDP(buf)
	require.NoError(t, err)

	msgType, respTxID, attrs := parseRawResponse(t, buf[:n])
	require.Equal(t, stunBindingSuccess, msgType)
	require.Equal(t, txID, respTxID)
	require.Contains(t, attrs, stunAttrXORMappedAddress)
	require.Contains(t, attrs, stunAttrOtherAddress)
}

func TestSTUNServerGolibClientAndNatholeIntegration(t *testing.T) {
	s := New(WithBindAddr("127.0.0.1"), WithBindPort(0), WithAlternatePort(0))
	require.NoError(t, s.Run())
	defer func() { require.NoError(t, s.Close()) }()

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	defer func() { _ = udpConn.Close() }()
	localPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	client, err := stun.NewClient(udpConn)
	require.NoError(t, err)

	primaryAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: s.BindPort()}
	txPrimary, err := stun.NewBindingTransaction(primaryAddr)
	require.NoError(t, err)
	require.NoError(t, udpConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	respPrimary, err := client.Do(txPrimary)
	require.NoError(t, err)
	require.NotNil(t, respPrimary.MappedAddr)
	require.True(t, net.ParseIP("127.0.0.1").Equal(respPrimary.MappedAddr.IP))
	require.Equal(t, localPort, respPrimary.MappedAddr.Port)
	require.NotNil(t, respPrimary.OtherAddr)
	require.True(t, net.ParseIP("127.0.0.1").Equal(respPrimary.OtherAddr.IP))
	require.Equal(t, s.AlternatePort(), respPrimary.OtherAddr.Port)

	altAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: s.AlternatePort()}
	txAlt, err := stun.NewBindingTransaction(altAddr)
	require.NoError(t, err)
	require.NoError(t, udpConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	respAlt, err := client.Do(txAlt)
	require.NoError(t, err)
	require.NotNil(t, respAlt.MappedAddr)
	require.True(t, net.ParseIP("127.0.0.1").Equal(respAlt.MappedAddr.IP))
	require.Equal(t, localPort, respAlt.MappedAddr.Port)
	require.Nil(t, respAlt.OtherAddr)

	// nathole.Discover
	stunEndpoint := fmt.Sprintf("127.0.0.1:%d", s.BindPort())
	addrs, discoveredLocal, err := nathole.Discover([]string{stunEndpoint}, "")
	require.NoError(t, err)
	discoveredLocalUDP := discoveredLocal.(*net.UDPAddr)
	expectedMapped := fmt.Sprintf("127.0.0.1:%d", discoveredLocalUDP.Port)
	require.Equal(t, []string{expectedMapped, expectedMapped}, addrs)

	// nathole.Prepare
	res, err := nathole.Prepare([]string{stunEndpoint}, nathole.PrepareOptions{})
	require.NoError(t, err)
	defer func() { _ = res.ListenConn.Close() }()
	require.Len(t, res.Addrs, 2)
	require.Equal(t, res.Addrs[0], res.Addrs[1])
	require.Equal(t, nathole.EasyNAT, res.NatType)
	require.Equal(t, nathole.BehaviorNoChange, res.Behavior)
}

func TestSTUNServerDropsMalformedAndRemainsHealthy(t *testing.T) {
	s := New(WithBindAddr("127.0.0.1"), WithBindPort(0), WithAlternatePort(0))
	require.NoError(t, s.Run())
	defer func() { require.NoError(t, s.Close()) }()

	txID := [stunTransactionIDSize]byte{1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6}
	makeHeader := func(msgType, declaredLen uint16, cookie uint32) []byte {
		b := make([]byte, stunHeaderSize)
		binary.BigEndian.PutUint16(b[0:2], msgType)
		binary.BigEndian.PutUint16(b[2:4], declaredLen)
		binary.BigEndian.PutUint32(b[4:8], cookie)
		copy(b[8:stunHeaderSize], txID[:])
		return b
	}

	truncatedAttr := append(makeHeader(stunBindingRequest, 4, stunMagicCookie), 0x80, 0x22, 0x00, 0x05)
	unpaddedOverflow := append(makeHeader(stunBindingRequest, 8, stunMagicCookie),
		0x80, 0x22, 0x00, 0x06,
		'a', 'b', 'c', 'd',
	)
	trailingAttrHeaderOnly := append(makeHeader(stunBindingRequest, 4, stunMagicCookie), 0x80, 0x22)
	oversized := bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 16250) // 65000 bytes

	badDatagrams := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: []byte{}},
		{name: "1_byte", data: []byte{0x00}},
		{name: "19_bytes", data: make([]byte, 19)},
		{name: "wrong_magic_cookie", data: makeHeader(stunBindingRequest, 0, 0x11223344)},
		{name: "top_bit_01", data: makeHeader(0x4001, 0, stunMagicCookie)},
		{name: "top_bit_10", data: makeHeader(0x8001, 0, stunMagicCookie)},
		{name: "top_bit_11", data: makeHeader(0xc001, 0, stunMagicCookie)},
		{name: "binding_success_response", data: makeHeader(stunBindingSuccess, 0, stunMagicCookie)},
		{name: "binding_error_response", data: makeHeader(0x0111, 0, stunMagicCookie)},
		{name: "other_method", data: makeHeader(0x0002, 0, stunMagicCookie)},
		{name: "unaligned_declared_len", data: append(makeHeader(stunBindingRequest, 2, stunMagicCookie), 0x00, 0x00)},
		{name: "mismatched_declared_len", data: makeHeader(stunBindingRequest, 4, stunMagicCookie)},
		{name: "trailing_garbage", data: append(makeHeader(stunBindingRequest, 0, stunMagicCookie), 0x01, 0x02, 0x03, 0x04)},
		{name: "truncated_attr_header", data: trailingAttrHeaderOnly},
		{name: "truncated_attr_value", data: truncatedAttr},
		{name: "truncated_attr_padding", data: unpaddedOverflow},
		{name: "oversized_65000B", data: oversized},
	}

	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	defer func() { _ = clientConn.Close() }()

	primaryAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: s.BindPort()}
	altAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: s.AlternatePort()}
	recvBuf := make([]byte, 1024)

	for _, tc := range badDatagrams {
		t.Run(tc.name, func(t *testing.T) {
			for _, target := range []*net.UDPAddr{primaryAddr, altAddr} {
				_, writeErr := clientConn.WriteToUDP(tc.data, target)
				require.NoError(t, writeErr)

				require.NoError(t, clientConn.SetReadDeadline(time.Now().Add(25*time.Millisecond)))
				_, _, readErr := clientConn.ReadFromUDP(recvBuf)
				var netErr net.Error
				require.ErrorAs(t, readErr, &netErr)
				require.True(t, netErr.Timeout(), "server must drop malformed datagram %s without replying", tc.name)
			}
		})
	}

	// Verify both sockets remain healthy after malformed datagrams.
	stunEndpoint := fmt.Sprintf("127.0.0.1:%d", s.BindPort())
	addrs, _, err := nathole.Discover([]string{stunEndpoint}, "")
	require.NoError(t, err)
	require.Len(t, addrs, 2)

	require.NoError(t, clientConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	stunClient, err := stun.NewClient(clientConn)
	require.NoError(t, err)
	tx, err := stun.NewBindingTransaction(primaryAddr)
	require.NoError(t, err)
	resp, err := stunClient.Do(tx)
	require.NoError(t, err)
	require.NotNil(t, resp.MappedAddr)
	require.NotNil(t, resp.OtherAddr)
}

func TestSTUNServerLifecycleAndRollback(t *testing.T) {
	t.Run("nil_server", func(t *testing.T) {
		var nilServer *Server
		require.Error(t, nilServer.Run())
		require.NotPanics(t, func() {
			require.NoError(t, nilServer.Close())
		})
		require.Equal(t, "", nilServer.BindAddr())
		require.Equal(t, 0, nilServer.BindPort())
		require.Equal(t, 0, nilServer.AlternatePort())
		require.Equal(t, "", nilServer.OtherAddr())
	})

	t.Run("zero_value_server", func(t *testing.T) {
		zeroBeforeRun := &Server{}
		require.NotPanics(t, func() {
			require.NoError(t, zeroBeforeRun.Close())
			require.NoError(t, zeroBeforeRun.Close())
		})
		require.Error(t, zeroBeforeRun.Run())

		freshZero := &Server{}
		require.NoError(t, freshZero.Run())
		require.Equal(t, defaultBindAddr, freshZero.BindAddr())
		require.Positive(t, freshZero.BindPort())
		require.Positive(t, freshZero.AlternatePort())
		require.NotEqual(t, freshZero.BindPort(), freshZero.AlternatePort())
		require.NotEmpty(t, freshZero.OtherAddr())

		addrs, _, err := nathole.Discover([]string{fmt.Sprintf("127.0.0.1:%d", freshZero.BindPort())}, "")
		require.NoError(t, err)
		require.Len(t, addrs, 2)
		require.NoError(t, freshZero.Close())
	})

	t.Run("repeated_run_run_after_close_and_port_release", func(t *testing.T) {
		s := New(WithBindPort(0), WithAlternatePort(0))
		require.NoError(t, s.Run())

		primaryPort := s.BindPort()
		altPort := s.AlternatePort()
		require.Positive(t, primaryPort)
		require.Positive(t, altPort)

		require.Error(t, s.Run(), "second Run() must fail")

		// Active sockets must still serve requests after rejected second Run().
		addrs, _, err := nathole.Discover([]string{fmt.Sprintf("127.0.0.1:%d", primaryPort)}, "")
		require.NoError(t, err)
		require.Len(t, addrs, 2)

		closeDone := make(chan error, 1)
		go func() {
			closeDone <- s.Close()
		}()
		select {
		case err = <-closeDone:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("Close() did not unblock ReadFromUDP in time")
		}

		// Close must be idempotent and Run after Close must fail.
		require.NoError(t, s.Close())
		require.Error(t, s.Run())

		// Both primary and alternate ports must be immediately rebindable.
		rebindPrimary, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", primaryPort))
		require.NoError(t, err, "primary port must be released after Close()")
		_ = rebindPrimary.Close()

		rebindAlt, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", altPort))
		require.NoError(t, err, "alternate port must be released after Close()")
		_ = rebindAlt.Close()
	})

	t.Run("invalid_bind_addr_and_ports", func(t *testing.T) {
		for _, addr := range []string{"0.0.0.0", "::", "invalid host name"} {
			s := New(WithBindAddr(addr))
			require.Error(t, s.Run(), "addr %q must be rejected", addr)
			require.NoError(t, s.Close())
		}

		for _, port := range []int{-1, 65536} {
			s1 := New(WithBindPort(port))
			require.Error(t, s1.Run())
			require.NoError(t, s1.Close())

			s2 := New(WithAlternatePort(port))
			require.Error(t, s2.Run())
			require.NoError(t, s2.Close())
		}
	})

	t.Run("primary_port_occupied", func(t *testing.T) {
		blocker, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = blocker.Close() }()

		busyPort := blocker.LocalAddr().(*net.UDPAddr).Port
		s := New(WithBindPort(busyPort), WithAlternatePort(0))
		require.Error(t, s.Run())
		require.NoError(t, s.Close())
	})

	t.Run("alternate_port_occupied_rolls_back_primary", func(t *testing.T) {
		primaryProbe, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		primaryPort := primaryProbe.LocalAddr().(*net.UDPAddr).Port
		_ = primaryProbe.Close()

		altBlocker, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = altBlocker.Close() }()
		altPort := altBlocker.LocalAddr().(*net.UDPAddr).Port

		s := New(WithBindPort(primaryPort), WithAlternatePort(altPort))
		require.Error(t, s.Run())

		// Primary socket MUST have been rolled back immediately before Run() returned.
		rebindPrimary, probeErr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", primaryPort))
		require.NoError(t, probeErr, "primary port must not leak when alternate bind fails")
		_ = rebindPrimary.Close()
		require.NoError(t, s.Close())
	})

	t.Run("same_primary_and_alternate_port_rolls_back_primary", func(t *testing.T) {
		probe, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		samePort := probe.LocalAddr().(*net.UDPAddr).Port
		_ = probe.Close()

		s := New(WithBindPort(samePort), WithAlternatePort(samePort))
		require.Error(t, s.Run())

		rebind, probeErr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", samePort))
		require.NoError(t, probeErr, "primary port must be rolled back when alternate == primary")
		_ = rebind.Close()
		require.NoError(t, s.Close())
	})
}

func TestSTUNServerConcurrency(t *testing.T) {
	t.Run("concurrent_nathole_discover", func(t *testing.T) {
		s := New(WithBindPort(0), WithAlternatePort(0))
		require.NoError(t, s.Run())
		defer func() { require.NoError(t, s.Close()) }()

		stunEndpoint := fmt.Sprintf("127.0.0.1:%d", s.BindPort())
		const clients = 16
		start := make(chan struct{})
		errs := make(chan error, clients)
		var wg sync.WaitGroup

		for range clients {
			wg.Go(func() {
				<-start
				addrs, localAddr, err := nathole.Discover([]string{stunEndpoint}, "")
				if err != nil {
					errs <- err
					return
				}
				if len(addrs) != 2 {
					errs <- fmt.Errorf("expected 2 addresses, got %d", len(addrs))
					return
				}
				localUDP, ok := localAddr.(*net.UDPAddr)
				if !ok {
					errs <- fmt.Errorf("unexpected local addr type %T", localAddr)
					return
				}
				expected := fmt.Sprintf("127.0.0.1:%d", localUDP.Port)
				if addrs[0] != expected || addrs[1] != expected {
					errs <- fmt.Errorf("unexpected discovered addresses: %v (want %s)", addrs, expected)
				}
			})
		}

		close(start)
		wg.Wait()
		close(errs)

		for err := range errs {
			require.NoError(t, err)
		}
	})

	t.Run("concurrent_run_and_close", func(t *testing.T) {
		for range 10 {
			s := New(WithBindPort(0), WithAlternatePort(0))
			const workers = 8
			start := make(chan struct{})
			var successCount atomic.Int32
			var errCount atomic.Int32
			var wg sync.WaitGroup

			for range workers {
				wg.Go(func() {
					<-start
					if err := s.Run(); err != nil {
						errCount.Add(1)
					} else {
						successCount.Add(1)
					}
				})
				wg.Go(func() {
					<-start
					if err := s.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
						t.Errorf("unexpected Close error: %v", err)
					}
				})
			}

			close(start)

			done := make(chan struct{})
			go func() {
				wg.Wait()
				close(done)
			}()

			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("concurrent Run/Close deadlocked")
			}

			require.LessOrEqual(t, successCount.Load(), int32(1))
			require.Equal(t, int32(workers), successCount.Load()+errCount.Load())
			require.NoError(t, s.Close())
		}
	})

	t.Run("nil_options_and_attributes_and_concurrent_close_under_traffic", func(t *testing.T) {
		var s *Server
		require.NotPanics(t, func() {
			s = New(nil, func(*Server) *Server { return nil }, WithBindAddr("127.0.0.1"), WithBindPort(0), WithAlternatePort(0))
		})
		require.NotNil(t, s)
		require.NoError(t, s.Run())

		clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		require.NoError(t, err)
		defer func() { _ = clientConn.Close() }()

		// Multiple attributes: zero-length attribute (0x8022, len=0) + comprehension-required CHANGE-REQUEST (0x0003, len=4).
		// Intentional mock behavior: stunserver ignores unknown attributes (including 0x0003) and replies with 0x0101 Binding Success.
		attrs := make([]byte, 0, 12)
		attrs = append(attrs, 0x80, 0x22, 0x00, 0x00)             // zero-length SOFTWARE attribute
		attrs = append(attrs, 0x00, 0x03, 0x00, 0x04, 0, 0, 0, 6) // CHANGE-REQUEST (change IP + port)
		txID := [stunTransactionIDSize]byte{0x10, 0x20, 0x30, 0x40, 1, 2, 3, 4, 5, 6, 7, 8}
		req := buildRawBindingRequest(txID, attrs)

		primaryAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: s.BindPort()}
		altAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: s.AlternatePort()}
		_, err = clientConn.WriteToUDP(req, primaryAddr)
		require.NoError(t, err)

		buf := make([]byte, 1024)
		require.NoError(t, clientConn.SetReadDeadline(time.Now().Add(2*time.Second)))
		n, _, err := clientConn.ReadFromUDP(buf)
		require.NoError(t, err)
		msgType, respTxID, parsedAttrs := parseRawResponse(t, buf[:n])
		require.Equal(t, stunBindingSuccess, msgType)
		require.Equal(t, txID, respTxID)
		require.Contains(t, parsedAttrs, stunAttrXORMappedAddress)
		require.Contains(t, parsedAttrs, stunAttrOtherAddress)

		// Active dual-socket traffic while concurrent Close() executes.
		stopSend := make(chan struct{})
		var sendWG sync.WaitGroup
		for _, target := range []*net.UDPAddr{primaryAddr, altAddr} {
			sendWG.Go(func() {
				c, dialErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
				if dialErr != nil {
					return
				}
				defer func() { _ = c.Close() }()
				for {
					select {
					case <-stopSend:
						return
					default:
						_, _ = c.WriteToUDP(req, target)
					}
				}
			})
		}

		time.Sleep(5 * time.Millisecond)
		var closeWG sync.WaitGroup
		for range 3 {
			closeWG.Go(func() {
				_ = s.Close()
			})
		}
		closeDone := make(chan struct{})
		go func() {
			closeWG.Wait()
			close(stopSend)
			sendWG.Wait()
			close(closeDone)
		}()
		select {
		case <-closeDone:
		case <-time.After(3 * time.Second):
			close(stopSend)
			sendWG.Wait()
			t.Fatal("STUNServer Close() deadlocked under active dual-socket traffic")
		}
	})
}
