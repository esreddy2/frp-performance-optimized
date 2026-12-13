// Copyright 2026 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

package msg

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/proto/wire"
)

func TestUDPPacketBinaryReadMsgIntoNilTargets(t *testing.T) {
	var typedNil *UDPPacket
	pkt := &UDPPacket{
		Content:    []byte("hello"),
		RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321},
	}

	for _, tc := range []struct {
		name      string
		writeMsg  Message
		out       Message
		wantError string
	}{
		{
			name:      "typed-nil UDPPacket on binary UDP frame",
			writeMsg:  pkt,
			out:       typedNil,
			wantError: "nil UDP packet target",
		},
		{
			name:      "typed-nil UDPPacket on non-UDP frame",
			writeMsg:  &Ping{Timestamp: 1},
			out:       typedNil,
			wantError: "nil UDP packet target",
		},
		{
			name:      "untyped nil on binary UDP frame",
			writeMsg:  pkt,
			out:       nil,
			wantError: "message target must be a pointer",
		},
		{
			name:      "untyped nil on non-UDP frame",
			writeMsg:  &Ping{Timestamp: 2},
			out:       nil,
			wantError: "message target must be a pointer",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			rw := NewV2BinaryUDPPacketReadWriter(&buf)
			require.NoError(t, rw.WriteMsg(tc.writeMsg))
			err := rw.ReadMsgInto(tc.out)
			require.ErrorContains(t, err, tc.wantError)
		})
	}
}

func TestUDPPacketBinaryInvalidLocalAddrAndFrameErrors(t *testing.T) {
	validRemote := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321}

	// Invalid LocalAddr on encode
	_, err := EncodeUDPPacketBinary(&UDPPacket{
		LocalAddr:  &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234, Zone: "bad"},
		RemoteAddr: validRemote,
	})
	require.ErrorContains(t, err, "local address")

	_, err = EncodeUDPPacketBinaryPayload(&UDPPacket{
		LocalAddr:  &net.UDPAddr{IP: net.IP{1, 2, 3}, Port: 1234},
		RemoteAddr: validRemote,
	})
	require.ErrorContains(t, err, "local address")

	// Invalid LocalAddr on decode (udpPacketFlagLocalAddr | udpPacketFlagRemoteAddr with unknown family 9)
	_, err = DecodeUDPPacketBinary([]byte{udpPacketFlagLocalAddr | udpPacketFlagRemoteAddr, 9, 0, 0})
	require.ErrorContains(t, err, "local address")

	// ReadMsg fallback for non-UDP message
	var pingBuf bytes.Buffer
	rwPing := NewV2BinaryUDPPacketReadWriter(&pingBuf)
	require.NoError(t, rwPing.WriteMsg(&Ping{Timestamp: 77}))
	gotMsg, err := rwPing.ReadMsg()
	require.NoError(t, err)
	gotPing, ok := gotMsg.(*Ping)
	require.True(t, ok)
	require.Equal(t, int64(77), gotPing.Timestamp)

	// Malformed / short / unknown wire.Frame errors for ReadMsgInto(&UDPPacket{}) and ReadMsg()
	for _, tc := range []struct {
		name      string
		frame     *wire.Frame
		wantError string
	}{
		{
			name:      "non-message frame type",
			frame:     &wire.Frame{Type: wire.FrameTypeClientHello, Payload: []byte("{}")},
			wantError: "unexpected frame type",
		},
		{
			name:      "short message payload",
			frame:     &wire.Frame{Type: wire.FrameTypeMessage, Payload: []byte{0x01}},
			wantError: "message frame payload too short",
		},
		{
			name:      "unknown message type id",
			frame:     &wire.Frame{Type: wire.FrameTypeMessage, Payload: []byte{0xff, 0xfe, '{', '}'}},
			wantError: "unknown message type",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			require.NoError(t, wire.NewConn(&buf).WriteFrame(tc.frame))
			rw := NewV2BinaryUDPPacketReadWriter(&buf)
			require.ErrorContains(t, rw.ReadMsgInto(&UDPPacket{}), tc.wantError)

			var buf2 bytes.Buffer
			require.NoError(t, wire.NewConn(&buf2).WriteFrame(tc.frame))
			rw2 := NewV2BinaryUDPPacketReadWriter(&buf2)
			_, err := rw2.ReadMsg()
			require.Error(t, err)
		})
	}

	// Direct decodeV2BinaryUDPPacketFrame error branches
	_, err = decodeV2BinaryUDPPacketFrame(&wire.Frame{Type: wire.FrameTypeServerHello, Payload: []byte("{}")})
	require.ErrorContains(t, err, "unexpected frame type")
	_, err = decodeV2BinaryUDPPacketFrame(&wire.Frame{Type: wire.FrameTypeMessage, Payload: []byte{0x01}})
	require.ErrorContains(t, err, "payload too short")
	_, err = decodeV2BinaryUDPPacketFrame(&wire.Frame{Type: wire.FrameTypeMessage, Payload: []byte{0x00, 0x0b, '{', '}'}})
	require.ErrorContains(t, err, "unexpected UDP packet message type")
}

func TestUDPPacketBinaryRoundTrip(t *testing.T) {
	payload := bytes.Repeat([]byte{0xa5}, 1472)
	in := &UDPPacket{
		Content: payload,
		LocalAddr: &net.UDPAddr{
			IP:   net.ParseIP("2001:db8::1"),
			Port: 1234,
			Zone: "en0",
		},
		RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321},
	}
	body, err := EncodeUDPPacketBinary(in)
	require.NoError(t, err)
	out, err := DecodeUDPPacketBinary(body)
	require.NoError(t, err)
	require.Equal(t, in.Content, out.Content)
	require.Equal(t, in.LocalAddr.String(), out.LocalAddr.String())
	require.Equal(t, in.RemoteAddr.String(), out.RemoteAddr.String())
	body[len(body)-1] ^= 0xff
	body[25] ^= 0xff
	require.Equal(t, byte(0xa5), out.Content[len(out.Content)-1], "decoded payload must own frame bytes")
	require.Equal(t, byte(203), out.RemoteAddr.IP.To4()[0], "decoded address must own frame bytes")
}

func TestUDPPacketBinarySizesAndOptionalLocalAddress(t *testing.T) {
	for _, size := range []int{0, 32, 128, 512, 1200, 1472, 4096, 49107, 65507} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			in := &UDPPacket{
				Content:    bytes.Repeat([]byte{byte(size)}, size),
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321},
			}
			body, err := EncodeUDPPacketBinary(in)
			require.NoError(t, err)
			out, err := DecodeUDPPacketBinary(body)
			require.NoError(t, err)
			require.Equal(t, len(in.Content), len(out.Content))
			if size == 0 {
				require.Empty(t, out.Content)
			} else {
				require.Equal(t, in.Content, out.Content)
			}
		})
	}
}

func TestUDPPacketBinaryMalformed(t *testing.T) {
	valid, err := EncodeUDPPacketBinary(&UDPPacket{
		Content:    []byte("payload"),
		RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321},
	})
	require.NoError(t, err)
	tests := [][]byte{
		{0x80, 0, 0},
		{0x02, 4, 1, 2},
		{0x02, 4, 1, 2, 3, 4, 0xd4},
		append(append([]byte(nil), valid...), 0),
	}
	for _, malformed := range tests {
		_, err := DecodeUDPPacketBinary(malformed)
		require.Error(t, err)
	}
	_, err = DecodeUDPPacketBinary([]byte{0, 0, 0})
	require.ErrorContains(t, err, "missing remote address")
	payloadLengthOffset := len(valid) - len("payload") - 2
	invalidPayloadLength := append([]byte(nil), valid...)
	binary.BigEndian.PutUint16(invalidPayloadLength[payloadLengthOffset:payloadLengthOffset+2], 0xffff)
	_, err = DecodeUDPPacketBinary(invalidPayloadLength)
	require.ErrorContains(t, err, "payload length")
	truncatedPayload := append([]byte(nil), valid[:payloadLengthOffset+2]...)
	binary.BigEndian.PutUint16(truncatedPayload[payloadLengthOffset:payloadLengthOffset+2], 1)
	_, err = DecodeUDPPacketBinary(truncatedPayload)
	require.ErrorContains(t, err, "truncated UDP payload")
	_, err = DecodeUDPPacketBinary(make([]byte, wire.DefaultMaxFramePayloadSize))
	require.ErrorContains(t, err, "frame payload length")

	badIPv4Zone := []byte{2, 4, 203, 0, 113, 9, 0xd4, 0x31, 1, 'z', 0, 0}
	_, err = DecodeUDPPacketBinary(badIPv4Zone)
	require.ErrorContains(t, err, "IPv4 zone")
	badFamily := []byte{2, 9, 0, 0}
	_, err = DecodeUDPPacketBinary(badFamily)
	require.ErrorContains(t, err, "unknown address family")
	badUTF8 := make([]byte, 0, 24)
	badUTF8 = append(badUTF8, 2, 6)
	badUTF8 = append(badUTF8, make([]byte, 16)...)
	badUTF8 = append(badUTF8, 0, 1, 1, 0xff, 0, 0)
	_, err = DecodeUDPPacketBinary(badUTF8)
	require.ErrorContains(t, err, "UTF-8")
}

func TestUDPPacketBinaryEncodeRejectsInvalidPackets(t *testing.T) {
	_, err := EncodeUDPPacketBinary(&UDPPacket{})
	require.ErrorContains(t, err, "missing remote address")
	_, err = EncodeUDPPacketBinary(&UDPPacket{
		LocalAddr: &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234},
	})
	require.ErrorContains(t, err, "missing remote address")
	_, err = EncodeUDPPacketBinary(&UDPPacket{
		Content:    make([]byte, MaxUDPPayloadSize+1),
		RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321},
	})
	require.ErrorContains(t, err, "exceeds limit")
	_, err = EncodeUDPPacketBinary(&UDPPacket{RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 1, Zone: "bad"}})
	require.ErrorContains(t, err, "IPv4 zone")
	_, err = EncodeUDPPacketBinary(&UDPPacket{RemoteAddr: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1, Zone: string(bytes.Repeat([]byte{'z'}, 256))}})
	require.ErrorContains(t, err, "zone exceeds")
	_, err = EncodeUDPPacketBinary(&UDPPacket{RemoteAddr: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1, Zone: string([]byte{0xff})}})
	require.ErrorContains(t, err, "UTF-8")
	_, err = EncodeUDPPacketBinary(&UDPPacket{RemoteAddr: &net.UDPAddr{Port: -1}})
	require.ErrorContains(t, err, "port out of range")
	_, err = EncodeUDPPacketBinary(&UDPPacket{RemoteAddr: &net.UDPAddr{Port: 65536}})
	require.ErrorContains(t, err, "port out of range")
	_, err = EncodeUDPPacketBinary(&UDPPacket{RemoteAddr: &net.UDPAddr{IP: net.IP{1, 2, 3}}})
	require.ErrorContains(t, err, "invalid IP")
	_, err = EncodeUDPPacketBinary(&UDPPacket{
		Content:    make([]byte, MaxUDPPayloadSize),
		RemoteAddr: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Zone: string(bytes.Repeat([]byte{'z'}, 255))},
	})
	require.ErrorContains(t, err, "frame payload length")
}

func TestV2BinaryUDPPacketReadWriterWriteMsgMatchesEncoder(t *testing.T) {
	remoteIPv4 := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321}
	for _, tc := range []struct {
		name    string
		packet  UDPPacket
		asValue bool
	}{
		{
			name: "IPv4 pointer with local address",
			packet: UDPPacket{
				Content:    []byte{0x00, 0xa5, 0xff},
				LocalAddr:  &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234},
				RemoteAddr: remoteIPv4,
			},
		},
		{
			name:   "IPv4 pointer without local address and with nil payload",
			packet: UDPPacket{RemoteAddr: remoteIPv4},
		},
		{
			name:    "IPv4 value",
			packet:  UDPPacket{Content: []byte("udp"), RemoteAddr: remoteIPv4},
			asValue: true,
		},
		{
			name: "IPv6 with zones and empty slice",
			packet: UDPPacket{
				Content:    []byte{},
				LocalAddr:  &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 1234, Zone: "en0"},
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: 54321, Zone: "en1"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectedBody, err := EncodeUDPPacketBinary(&tc.packet)
			require.NoError(t, err)

			var buf bytes.Buffer
			rw := NewV2BinaryUDPPacketReadWriter(&buf)
			var message Message = &tc.packet
			if tc.asValue {
				message = tc.packet
			}
			require.NoError(t, rw.WriteMsg(message))

			frame, err := wire.NewConn(&buf).ReadFrame()
			require.NoError(t, err)
			require.Equal(t, wire.FrameTypeMessage, frame.Type)
			require.GreaterOrEqual(t, len(frame.Payload), 2)
			require.Equal(t, V2TypeUDPPacketBinary, binary.BigEndian.Uint16(frame.Payload[:2]))
			require.Equal(t, expectedBody, frame.Payload[2:])
		})
	}
}

func TestUDPPacketBinaryEncodeGuardsAndTightCapacity(t *testing.T) {
	localIPv4 := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234}
	remoteIPv4 := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321}

	var typedNil *UDPPacket
	for _, fn := range []func(*UDPPacket) ([]byte, error){EncodeUDPPacketBinary, EncodeUDPPacketBinaryPayload} {
		_, err := fn(nil)
		require.ErrorContains(t, err, "nil UDP packet")
		_, err = fn(typedNil)
		require.ErrorContains(t, err, "nil UDP packet")
	}

	for _, pkt := range []*UDPPacket{
		{},
		{LocalAddr: localIPv4},
	} {
		_, err := EncodeUDPPacketBinaryPayload(pkt)
		require.ErrorContains(t, err, "missing remote address")
	}

	_, err := EncodeUDPPacketBinaryPayload(&UDPPacket{
		Content:    make([]byte, MaxUDPPayloadSize+1),
		RemoteAddr: remoteIPv4,
	})
	require.ErrorContains(t, err, "exceeds limit")

	var buf bytes.Buffer
	rw := NewV2BinaryUDPPacketReadWriter(&buf)
	require.ErrorContains(t, rw.WriteMsg(nil), "nil message")
	require.ErrorContains(t, rw.WriteMsg(typedNil), "nil UDP packet")
	require.ErrorContains(t, rw.WriteMsg(&UDPPacket{}), "missing remote address")
	require.ErrorContains(t, rw.WriteMsg(&UDPPacket{LocalAddr: localIPv4}), "missing remote address")
	require.ErrorContains(t, rw.WriteMsg(UDPPacket{}), "missing remote address")
	require.NoError(t, rw.WriteMsg(&Ping{Timestamp: 7}))

	for _, pkt := range []*UDPPacket{
		{
			Content:    []byte("tight-capacity"),
			LocalAddr:  localIPv4,
			RemoteAddr: remoteIPv4,
		},
		{
			Content:    bytes.Repeat([]byte{0xab}, MaxUDPPayloadSize),
			RemoteAddr: remoteIPv4,
		},
	} {
		body, err := EncodeUDPPacketBinary(pkt)
		require.NoError(t, err)
		require.Equal(t, len(body), cap(body), "EncodeUDPPacketBinary should not leave unused headroom")

		payload, err := EncodeUDPPacketBinaryPayload(pkt)
		require.NoError(t, err)
		require.Equal(t, len(payload), cap(payload))
		require.Equal(t, V2TypeUDPPacketBinary, binary.BigEndian.Uint16(payload[:2]))
		require.Equal(t, body, payload[2:])
	}
}

type discardReadWriter struct{}

func (discardReadWriter) Read([]byte) (int, error)    { return 0, io.EOF }
func (discardReadWriter) Write(p []byte) (int, error) { return len(p), nil }

func TestUDPPacketBinaryAllocations(t *testing.T) {
	if raceDetectorEnabled {
		t.Skip("testing.AllocsPerRun is skewed under -race (sync.Pool drops pooled buffers)")
	}
	packet := &UDPPacket{
		Content:    bytes.Repeat([]byte{0x5a}, 1200),
		LocalAddr:  &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 23456},
		RemoteAddr: &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 12345},
	}
	rw := NewV2BinaryUDPPacketReadWriter(discardReadWriter{})

	var sink []byte
	require.Equal(t, float64(1), testing.AllocsPerRun(100, func() {
		var err error
		sink, err = EncodeUDPPacketBinary(packet)
		if err != nil {
			t.Fatal(err)
		}
	}))
	require.Equal(t, float64(1), testing.AllocsPerRun(100, func() {
		var err error
		sink, err = EncodeUDPPacketBinaryPayload(packet)
		if err != nil {
			t.Fatal(err)
		}
	}))
	require.Equal(t, float64(2), testing.AllocsPerRun(100, func() {
		if err := rw.WriteMsg(packet); err != nil {
			t.Fatal(err)
		}
	}))
	_ = sink
}

func TestV2BinaryUDPPacketReadWriterPreservesOtherMessages(t *testing.T) {
	var buf bytes.Buffer
	rw := NewV2BinaryUDPPacketReadWriter(&buf)
	in := &UDPPacket{Content: []byte("udp"), RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321}}
	require.NoError(t, rw.WriteMsg(in))
	require.NoError(t, rw.WriteMsg(&Ping{Timestamp: 7}))
	frameConn := wire.NewConn(&buf)
	frame, err := frameConn.ReadFrame()
	require.NoError(t, err)
	require.Equal(t, V2TypeUDPPacketBinary, binary.BigEndian.Uint16(frame.Payload[:2]))
	frame, err = frameConn.ReadFrame()
	require.NoError(t, err)
	require.Equal(t, V2TypePing, binary.BigEndian.Uint16(frame.Payload[:2]))
}

func assertUDPAddrEqual(t *testing.T, want, got *net.UDPAddr) {
	t.Helper()
	if want == nil {
		require.Nil(t, got)
		return
	}
	require.NotNil(t, got)
	require.True(t, want.IP.Equal(got.IP), "IP mismatch: want %v got %v", want.IP, got.IP)
	require.Equal(t, want.Port, got.Port)
	require.Equal(t, want.Zone, got.Zone)
}

func TestV2BinaryUDPPacketReadWriterRoundTripExtensive(t *testing.T) {
	for _, tc := range []struct {
		name    string
		packet  UDPPacket
		asValue bool
	}{
		{
			name: "IPv4 pointer with local and remote",
			packet: UDPPacket{
				Content:    []byte("ipv4-both"),
				LocalAddr:  &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234},
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321},
			},
		},
		{
			name: "IPv4 value without local",
			packet: UDPPacket{
				Content:    []byte("ipv4-val"),
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321},
			},
			asValue: true,
		},
		{
			name: "IPv4 nil content",
			packet: UDPPacket{
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321},
			},
		},
		{
			name: "IPv4 empty slice",
			packet: UDPPacket{
				Content:    []byte{},
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321},
			},
		},
		{
			name: "IPv6 with zones on both addresses",
			packet: UDPPacket{
				Content:    []byte("ipv6-zoned"),
				LocalAddr:  &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 1234, Zone: "en0"},
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: 54321, Zone: "en1"},
			},
		},
		{
			name: "IPv6 value with zone on remote only",
			packet: UDPPacket{
				Content:    []byte{0x01, 0x02},
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: 54321, Zone: "eth0"},
			},
			asValue: true,
		},
		{
			name: "MaxUDPPayloadSize with IPv4 local and remote",
			packet: UDPPacket{
				Content:    bytes.Repeat([]byte{0xab}, MaxUDPPayloadSize),
				LocalAddr:  &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234},
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321},
			},
		},
		{
			name: "MaxUDPPayloadSize with IPv6 zoned remote",
			packet: UDPPacket{
				Content:    bytes.Repeat([]byte{0xcd}, MaxUDPPayloadSize),
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: 54321, Zone: "en0"},
			},
		},
		{
			name: "Max frame payload boundary with IPv6 zones on both",
			packet: UDPPacket{
				Content:    bytes.Repeat([]byte{0xef}, wire.DefaultMaxFramePayloadSize-2-(1+23+23+2)),
				LocalAddr:  &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 1234, Zone: "en0"},
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: 54321, Zone: "en1"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var message Message = &tc.packet
			if tc.asValue {
				message = tc.packet
			}

			t.Run("ReadMsg", func(t *testing.T) {
				var buf bytes.Buffer
				writer, err := NewUDPPacketReadWriter(&buf, wire.ProtocolV2, wire.UDPPacketCodecBinary)
				require.NoError(t, err)
				require.NoError(t, writer.WriteMsg(message))

				reader, err := NewUDPPacketReadWriter(&buf, wire.ProtocolV2, wire.UDPPacketCodecBinary)
				require.NoError(t, err)
				gotMsg, err := reader.ReadMsg()
				require.NoError(t, err)
				outPacket, ok := gotMsg.(*UDPPacket)
				require.True(t, ok)

				assertUDPAddrEqual(t, tc.packet.LocalAddr, outPacket.LocalAddr)
				assertUDPAddrEqual(t, tc.packet.RemoteAddr, outPacket.RemoteAddr)
				if len(tc.packet.Content) == 0 {
					require.Empty(t, outPacket.Content)
				} else {
					require.Equal(t, tc.packet.Content, outPacket.Content)
				}
			})

			t.Run("ReadMsgInto", func(t *testing.T) {
				var buf bytes.Buffer
				writer, err := NewUDPPacketReadWriter(&buf, wire.ProtocolV2, wire.UDPPacketCodecBinary)
				require.NoError(t, err)
				require.NoError(t, writer.WriteMsg(message))

				reader, err := NewUDPPacketReadWriter(&buf, wire.ProtocolV2, wire.UDPPacketCodecBinary)
				require.NoError(t, err)
				var outPacket UDPPacket
				require.NoError(t, reader.ReadMsgInto(&outPacket))

				assertUDPAddrEqual(t, tc.packet.LocalAddr, outPacket.LocalAddr)
				assertUDPAddrEqual(t, tc.packet.RemoteAddr, outPacket.RemoteAddr)
				if len(tc.packet.Content) == 0 {
					require.Empty(t, outPacket.Content)
				} else {
					require.Equal(t, tc.packet.Content, outPacket.Content)
				}
			})
		})
	}

	t.Run("ReadMsgInto reuse and mixed messages", func(t *testing.T) {
		var buf bytes.Buffer
		writer, err := NewUDPPacketReadWriter(&buf, wire.ProtocolV2, wire.UDPPacketCodecBinary)
		require.NoError(t, err)

		first := &UDPPacket{
			Content:    []byte("first-zoned"),
			LocalAddr:  &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 1234, Zone: "en0"},
			RemoteAddr: &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: 54321, Zone: "en1"},
		}
		second := &Ping{Timestamp: 42}
		third := &UDPPacket{
			Content:    []byte{},
			RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321},
		}
		require.NoError(t, writer.WriteMsg(first))
		require.NoError(t, writer.WriteMsg(second))
		require.NoError(t, writer.WriteMsg(third))

		reader, err := NewUDPPacketReadWriter(&buf, wire.ProtocolV2, wire.UDPPacketCodecBinary)
		require.NoError(t, err)

		var reusable UDPPacket
		require.NoError(t, reader.ReadMsgInto(&reusable))
		assertUDPAddrEqual(t, first.LocalAddr, reusable.LocalAddr)
		assertUDPAddrEqual(t, first.RemoteAddr, reusable.RemoteAddr)
		require.Equal(t, first.Content, reusable.Content)

		var ping Ping
		require.NoError(t, reader.ReadMsgInto(&ping))
		require.Equal(t, int64(42), ping.Timestamp)

		require.NoError(t, reader.ReadMsgInto(&reusable))
		require.Nil(t, reusable.LocalAddr)
		assertUDPAddrEqual(t, third.RemoteAddr, reusable.RemoteAddr)
		require.Nil(t, reusable.Content)
	})

	t.Run("ReadMsgInto type mismatch errors", func(t *testing.T) {
		var udpBuf bytes.Buffer
		rw, err := NewUDPPacketReadWriter(&udpBuf, wire.ProtocolV2, wire.UDPPacketCodecBinary)
		require.NoError(t, err)
		require.NoError(t, rw.WriteMsg(&UDPPacket{
			Content:    []byte("hello"),
			RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321},
		}))
		err = rw.ReadMsgInto(&Ping{})
		require.ErrorContains(t, err, "unknown v2 message type 19")

		var pingBuf bytes.Buffer
		rwPing, err := NewUDPPacketReadWriter(&pingBuf, wire.ProtocolV2, wire.UDPPacketCodecBinary)
		require.NoError(t, err)
		require.NoError(t, rwPing.WriteMsg(&Ping{Timestamp: 99}))
		err = rwPing.ReadMsgInto(&UDPPacket{})
		require.ErrorContains(t, err, "unexpected UDP packet message type 11")
	})
}

func TestV2BinaryUDPPacketReadWriterRoundTripAndCodecInvariant(t *testing.T) {
	in := &UDPPacket{Content: []byte("udp"), RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 54321}}
	var binaryStream bytes.Buffer
	binaryWriter, err := NewUDPPacketReadWriter(&binaryStream, wire.ProtocolV2, wire.UDPPacketCodecBinary)
	require.NoError(t, err)
	require.NoError(t, binaryWriter.WriteMsg(in))
	binaryReader, err := NewUDPPacketReadWriter(&binaryStream, wire.ProtocolV2, wire.UDPPacketCodecBinary)
	require.NoError(t, err)
	out, err := binaryReader.ReadMsg()
	require.NoError(t, err)
	require.Equal(t, in.Content, out.(*UDPPacket).Content)

	for _, read := range []func(ReadWriter) error{
		func(rw ReadWriter) error {
			_, err := rw.ReadMsg()
			return err
		},
		func(rw ReadWriter) error {
			return rw.ReadMsgInto(&UDPPacket{})
		},
	} {
		var jsonStream bytes.Buffer
		jsonRW, err := NewReadWriter(&jsonStream, wire.ProtocolV2)
		require.NoError(t, err)
		require.NoError(t, jsonRW.WriteMsg(in))
		negotiatedReader, err := NewUDPPacketReadWriter(&jsonStream, wire.ProtocolV2, wire.UDPPacketCodecBinary)
		require.NoError(t, err)
		require.ErrorContains(t, read(negotiatedReader), "JSON UDP packet after binary codec negotiation")
	}

	var fallbackStream bytes.Buffer
	fallbackWriter, err := NewUDPPacketReadWriter(&fallbackStream, wire.ProtocolV2, "")
	require.NoError(t, err)
	require.NoError(t, fallbackWriter.WriteMsg(in))
	frame, err := wire.NewConn(&fallbackStream).ReadFrame()
	require.NoError(t, err)
	require.Equal(t, V2TypeUDPPacket, binary.BigEndian.Uint16(frame.Payload[:2]))
}

func TestNewUDPPacketReadWriterDefaultProtocolUsesV1(t *testing.T) {
	var stream bytes.Buffer
	rw, err := NewUDPPacketReadWriter(&stream, "", "")
	require.NoError(t, err)
	require.IsType(t, &V1ReadWriter{}, rw)
	require.NoError(t, rw.WriteMsg(&UDPPacket{Content: []byte("legacy")}))
	require.Equal(t, TypeUDPPacket, stream.Bytes()[0])
}

func TestNewUDPPacketReadWriterRejectsInvalidSelection(t *testing.T) {
	for _, tc := range []struct {
		name           string
		wireProtocol   string
		udpPacketCodec string
		errorSubstring string
	}{
		{
			name:           "binary codec over v1",
			wireProtocol:   wire.ProtocolV1,
			udpPacketCodec: wire.UDPPacketCodecBinary,
			errorSubstring: "requires wire protocol v2",
		},
		{
			name:           "binary codec over default protocol",
			udpPacketCodec: wire.UDPPacketCodecBinary,
			errorSubstring: "requires wire protocol v2",
		},
		{
			name:           "unknown v2 codec",
			wireProtocol:   wire.ProtocolV2,
			udpPacketCodec: "unknown",
			errorSubstring: "unsupported UDP packet codec",
		},
		{
			name:           "unknown wire protocol",
			wireProtocol:   "unknown",
			errorSubstring: "unsupported wire protocol",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rw, err := NewUDPPacketReadWriter(&bytes.Buffer{}, tc.wireProtocol, tc.udpPacketCodec)
			require.Nil(t, rw)
			require.ErrorContains(t, err, tc.errorSubstring)
		})
	}
}

func FuzzDecodeUDPPacketBinary(f *testing.F) {
	f.Add([]byte{0, 0, 0})
	f.Add([]byte{2, 4, 203, 0, 113, 9, 0xd4, 0x31, 0, 0, 1})
	f.Fuzz(func(t *testing.T, body []byte) {
		_, _ = DecodeUDPPacketBinary(body)
	})
}
