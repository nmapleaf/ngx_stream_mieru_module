package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"time"

	"github.com/enfein/mieru/v3/pkg/cipher"
	mieruprotocol "github.com/enfein/mieru/v3/pkg/protocol"
)

const packetSessionID uint32 = 0x50607080

var packetChunks = [][]byte{[]byte("packet open request"), []byte("UDP client payload one"), pattern(257)}
var packetServerProtocols = []uint8{3, 7, 9, 5}
var packetServerPayloads = [][]byte{[]byte("packet open response"), pattern(257), nil, nil}

const packetHeader = `/*
 * 黄金向量：mieru v3.36 PacketUnderlay UDP 编解码；make vectors 生成。
 * 前提：Go 工具链及 Makefile 指定的上游副本可用。裸 make test 不依赖 Go。
 * 私有 wrapper 在 UDP loopback 两端运行真实 client/server Session 与
 * PacketUnderlay：固定 session、open、两段数据、ACK、close；捕获每次 WriteTo。
 *
 * nonce、padding 与 metadata 时间来自真实上游路径，因此本向量每次重生成
 * 会变化；unix_sec 被记录，C 测试用它恢复对应三窗口密钥与 timestamp 验证。
 *
 * 合成角落由 wrapper 按记录输入构造，逐个经原版 decrypt、Unmarshal、parse
 * 回读。nonce/prefix/suffix/paddingBit 均为记录输入，无 hostname 派生标量。
 * 10/11 是双向 LE data（不是 LE ack）；11 的空载荷仅测试 decode。
 * C->Go 反向序列由完整随机 encode 路径生成，packet-check 用真实服务端
 * readOneSegment 的已存在 session/block 路径校验，不启动 dispatch。
 */

typedef struct {
    const char *name, *username, *password;
    uint64_t unix_sec;
    unsigned mtu, captured, reject;
    uint8_t protocol, mode;
    uint32_t timestamp_min, session_id, seq, unack_seq;
    uint16_t window_size;
    uint8_t status, fragment, prefix_len;
    uint16_t wire_payload_len;
    uint8_t suffix_len;
    uint32_t mask;
    uint16_t extracted_len;
    uint8_t rotation, padding_bit;
    const uint8_t *nonce, *prefix, *suffix, *payload, *wire;
    size_t payload_len, wire_len;
} gv_packet_vector_t;

`

type packetCase struct {
	p      mieruprotocol.GoldvecPacket
	user   int
	reject bool
}

func packetArray(c *cWriter, name string, b []byte) string {
	if len(b) == 0 {
		return "NULL"
	}
	c.printf("static const uint8_t %s[%d] = ", name, len(b))
	c.segmentHexBlock(b, "")
	c.printf(";\n")
	return name
}

func cmdPacket(path string) error {
	var cases []packetCase
	for i, u := range users {
		packets, err := mieruprotocol.GoldvecCaptureClientPackets(u.name, u.password, packetSessionID, packetChunks)
		if err != nil {
			return fmt.Errorf("capture %s: %w", u.name, err)
		}
		for _, p := range packets {
			cases = append(cases, packetCase{p: p, user: i})
		}
	}
	serial := 0
	unixSec := time.Now().Unix()
	add := func(name string, protocol, mode, rotation uint8, prefix, suffix, payload int) error {
		u := serial % len(users)
		p, err := mieruprotocol.GoldvecSyntheticPacket(users[u].name, users[u].password, name, unixSec, serial, protocol, mode, rotation, prefix, suffix, payload, 1500)
		if err != nil {
			return err
		}
		cases = append(cases, packetCase{p: p, user: u})
		serial++
		return nil
	}
	for protocol := uint8(2); protocol <= 5; protocol++ {
		for _, n := range []int{0, 19} {
			if err := add(fmt.Sprintf("session-%d-payload-%d", protocol, n), protocol, 0, 0, 0, 23, n); err != nil {
				return err
			}
		}
	}
	for _, protocol := range []uint8{7, 8, 10, 11} {
		for padding := 0; padding < 3; padding++ {
			prefix, suffix := 0, 0
			if padding >= 1 {
				prefix = 13
			}
			if padding == 2 {
				suffix = 29
			}
			n, mode := 31, uint8(0)
			if protocol == 8 {
				n = 0
			}
			if protocol >= 10 {
				mode = 1
			}
			if err := add(fmt.Sprintf("matrix-%d-padding-%d", protocol, padding), protocol, mode, 0, prefix, suffix, n); err != nil {
				return err
			}
		}
	}
	for mode := uint8(1); mode <= 4; mode++ {
		for _, rotation := range []uint8{0, 1, 15, 16, 240} {
			for _, protocol := range []uint8{10, 11} {
				if err := add(fmt.Sprintf("le-%d-mode-%d-rotation-%d", protocol, mode, rotation), protocol, mode, rotation, 7, 11, 33); err != nil {
					return err
				}
			}
		}
		if err := add(fmt.Sprintf("le-empty-mode-%d", mode), 11, mode, 16, 13, 29, 0); err != nil {
			return err
		}
	}
	for _, n := range []int{1412, 1411} {
		if err := add(fmt.Sprintf("mtu-%d", 88+n), 7, 0, 0, 0, 0, n); err != nil {
			return err
		}
		if len(cases[len(cases)-1].p.Wire) != 88+n {
			return fmt.Errorf("MTU construction mismatch")
		}
	}
	// Negative vectors start from one otherwise valid original-verified packet.
	base := cases[len(cases)-1]
	for kind := 0; kind < 3; kind++ {
		tc := base
		tc.reject = true
		tc.p.Wire = append([]byte(nil), base.p.Wire...)
		switch kind {
		case 0:
			tc.p.Name = "negative-payload-tag-bit"
			tc.p.Wire[len(tc.p.Wire)-1] ^= 1
		case 1:
			tc.p.Name = "negative-truncated-one-byte"
			tc.p.Wire = tc.p.Wire[:len(tc.p.Wire)-1]
		case 2:
			tc.p.Name = "negative-authenticated-padding-mismatch"
			meta := append([]byte(nil), tc.p.Meta...)
			meta[24]++
			u := users[tc.user]
			keys := liveKeys(cipher.HashPassword([]byte(u.password), []byte(u.name)), time.Unix(tc.p.UnixSec, 0))
			matched := false
			for _, key := range keys {
				if bytes.Equal(xseal(key, tc.p.Nonce, tc.p.Meta), tc.p.Wire[24:72]) {
					copy(tc.p.Wire[24:72], xseal(key, tc.p.Nonce, meta))
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("negative fixture key not found")
			}
		}
		if err := mieruprotocol.GoldvecCheckMalformedPacket(users[tc.user].name, users[tc.user].password, tc.p.Wire); err != nil {
			return fmt.Errorf("%s negative self-check: %w", tc.p.Name, err)
		}
		cases = append(cases, tc)
	}
	c, done := newCWriter(path)
	defer done()
	c.printf("%s", packetHeader)
	names := make([][5]string, len(cases))
	for i, tc := range cases {
		for j, b := range [][]byte{tc.p.Nonce, tc.p.Prefix, tc.p.Suffix, tc.p.Payload, tc.p.Wire} {
			names[i][j] = packetArray(c, fmt.Sprintf("gv_packet_%d_%d", i, j), b)
		}
	}
	c.printf("\nstatic const gv_packet_vector_t goldvec_packet_vectors[%d] = {\n", len(cases))
	for i, tc := range cases {
		p, m := tc.p, tc.p.Meta
		mode, status, fragment, prefix, suffix, rotation := uint8(0), uint8(0), uint8(0), uint8(0), m[17], uint8(0)
		unack, mask := uint32(0), uint32(0)
		window, extracted, body := uint16(0), uint16(0), binary.BigEndian.Uint16(m[15:])
		if m[0] <= 5 {
			status = m[14]
		} else {
			unack, window, fragment, prefix, body, suffix = binary.BigEndian.Uint32(m[14:]), binary.BigEndian.Uint16(m[18:]), m[20], m[21], binary.BigEndian.Uint16(m[22:]), m[24]
			if m[0] >= 10 {
				mode, mask, extracted, rotation = m[1], binary.BigEndian.Uint32(m[25:]), binary.BigEndian.Uint16(m[29:]), m[31]
			}
		}
		captured, reject := 0, 0
		if p.Captured {
			captured = 1
		}
		if tc.reject {
			reject = 1
		}
		c.printf("    { %s, %s, %s, %dULL, %d, %d, %d,\n", cString(p.Name), cString(users[tc.user].name), cString(users[tc.user].password), p.UnixSec, p.MTU, captured, reject)
		c.printf("      %d, %d, %dU, 0x%08xU, 0x%08xU, 0x%08xU, %d, %d, %d, %d, %d, %d, 0x%08xU, %d, %d, %d,\n", m[0], mode, binary.BigEndian.Uint32(m[2:]), binary.BigEndian.Uint32(m[6:]), binary.BigEndian.Uint32(m[10:]), unack, window, status, fragment, prefix, body, suffix, mask, extracted, rotation, p.PaddingBit)
		c.printf("      %s, %s, %s, %s, %s, %d, %d },\n", names[i][0], names[i][1], names[i][2], names[i][3], names[i][4], len(p.Payload), len(p.Wire))
	}
	c.printf("};\n\n")
	c.printf("static const char gv_packet_server_username[] = %s;\nstatic const char gv_packet_server_password[] = %s;\n", cString(users[0].name), cString(users[0].password))
	c.printf("static const uint32_t gv_packet_server_session_id = 0x%08xU;\n", packetSessionID)
	for i, payload := range packetServerPayloads {
		packetArray(c, fmt.Sprintf("gv_packet_server_payload_%d", i), payload)
	}
	c.printf("static const struct { uint8_t protocol; const uint8_t *payload; size_t len; } gv_packet_server_segments[] = {\n")
	for i, payload := range packetServerPayloads {
		ptr := "NULL"
		if len(payload) > 0 {
			ptr = fmt.Sprintf("gv_packet_server_payload_%d", i)
		}
		c.printf("    { %d, %s, %d },\n", packetServerProtocols[i], ptr, len(payload))
	}
	c.printf("};\n")
	return nil
}

func cmdPacketCheck(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(b) < 8 || string(b[:4]) != "GVP1" || binary.BigEndian.Uint32(b[4:8]) != uint32(len(packetServerProtocols)) {
		return fmt.Errorf("invalid packet file header/count")
	}
	b = b[8:]
	var wires [][]byte
	for range packetServerProtocols {
		if len(b) < 4 {
			return fmt.Errorf("truncated frame length")
		}
		n := int(binary.BigEndian.Uint32(b))
		b = b[4:]
		if n < 72 || n > 1500 || n > len(b) {
			return fmt.Errorf("invalid frame length %d", n)
		}
		wires = append(wires, b[:n])
		b = b[n:]
	}
	if len(b) != 0 {
		return fmt.Errorf("unconsumed trailing bytes: %d", len(b))
	}
	if err := mieruprotocol.GoldvecVerifyServerPackets(users[0].name, users[0].password, packetSessionID, wires, packetServerProtocols, packetServerPayloads); err != nil {
		return err
	}
	fmt.Printf("packet-check: consumed all %d C packets; fields and payloads verified by real Go server\n", len(wires))
	return nil
}
