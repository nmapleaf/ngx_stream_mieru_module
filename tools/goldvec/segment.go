package main

import (
	"bytes"
	"fmt"
	"os"

	mieruprotocol "github.com/enfein/mieru/v3/pkg/protocol"
	mierurng "github.com/enfein/mieru/v3/pkg/rng"
)

const fixedSegmentTimestampMin uint32 = 29_800_000

const segmentHeader = `/*
 * 黄金向量：mieru metadata 与 low-entropy body 编解码。
 *
 * 本文件由 tools/goldvec 自动生成，请勿手改：
 *     make vectors
 *
 * 生成器通过 make vectors 创建私有 mieru 源码副本，并注入仅供 goldvec
 * 使用的导出 wrapper。固定 timestamp 由 wrapper 参数化；每个 metadata
 * 场景还会在当前分钟与原版 Marshal/Unmarshal 逐字节对拍。low-entropy
 * 输出全部经过原版 decodeLowEntropyPayload 回读。
 *
 * low-entropy wire 仅表示载荷层：encoded body || 16-byte AEAD tag；tag
 * 不参与 low-entropy 编码，metadata payload_len 只计算 encoded body。
 */
#include "vectors.h"

`

type segmentSessionCase struct {
	name string
	meta mieruprotocol.GoldvecSessionMeta
	wire []byte
}

type segmentDataCase struct {
	name string
	meta mieruprotocol.GoldvecDataMeta
	wire []byte
}

type segmentLECase struct {
	name          string
	dataMetaIndex int
	mode          uint8
	mask          uint32
	rotation      uint8
	paddingBit    uint8
	source        []byte
	encodedWire   []byte
	encodedLen    int
}

func buildSegmentSessionCases() ([]segmentSessionCase, error) {
	metas := []struct {
		name string
		meta mieruprotocol.GoldvecSessionMeta
	}{
		{"open-request-empty", mieruprotocol.GoldvecSessionMeta{Protocol: 2, TimestampMin: fixedSegmentTimestampMin, SessionID: 0x01020304, Seq: 0, StatusCode: 0, PayloadLen: 0, SuffixLen: 0}},
		{"open-request-max-payload", mieruprotocol.GoldvecSessionMeta{Protocol: 2, TimestampMin: fixedSegmentTimestampMin + 1, SessionID: 0xffffffff, Seq: 0x10203040, StatusCode: 1, PayloadLen: 1024, SuffixLen: 255}},
		{"open-response-mixed", mieruprotocol.GoldvecSessionMeta{Protocol: 3, TimestampMin: fixedSegmentTimestampMin + 2, SessionID: 0x89abcdef, Seq: 0x76543210, StatusCode: 0, PayloadLen: 17, SuffixLen: 23}},
		{"open-response-zero-session", mieruprotocol.GoldvecSessionMeta{Protocol: 3, TimestampMin: fixedSegmentTimestampMin + 3, SessionID: 0, Seq: 0xffffffff, StatusCode: 1, PayloadLen: 1, SuffixLen: 1}},
		{"close-request", mieruprotocol.GoldvecSessionMeta{Protocol: 4, TimestampMin: fixedSegmentTimestampMin + 4, SessionID: 0x13579bdf, Seq: 0x2468ace0, StatusCode: 0, PayloadLen: 0, SuffixLen: 41}},
		{"close-response-max-payload", mieruprotocol.GoldvecSessionMeta{Protocol: 5, TimestampMin: fixedSegmentTimestampMin + 5, SessionID: 0xa5a5a5a5, Seq: 0x5a5a5a5a, StatusCode: 255, PayloadLen: 1024, SuffixLen: 7}},
	}

	out := make([]segmentSessionCase, 0, len(metas))
	for _, tc := range metas {
		m := tc.meta
		wire := mieruprotocol.GoldvecMarshalSessionMeta(m.Protocol, m.TimestampMin, m.SessionID, m.Seq, m.StatusCode, m.PayloadLen, m.SuffixLen)
		decoded, err := mieruprotocol.GoldvecUnmarshalSessionMeta(wire, m.TimestampMin)
		if err != nil {
			return nil, fmt.Errorf("%s fixed-time wrapper unmarshal: %w", tc.name, err)
		}
		if decoded != m {
			return nil, fmt.Errorf("%s fixed-time session round trip mismatch: got %+v want %+v", tc.name, decoded, m)
		}
		if _, err := mieruprotocol.GoldvecUnmarshalSessionMeta(wire, m.TimestampMin+1); err != nil {
			return nil, fmt.Errorf("%s timestamp +1 probe: %w", tc.name, err)
		}
		if _, err := mieruprotocol.GoldvecUnmarshalSessionMeta(wire, m.TimestampMin+2); err == nil {
			return nil, fmt.Errorf("%s timestamp +2 probe unexpectedly accepted", tc.name)
		}
		if err := mieruprotocol.GoldvecSelfCheckSessionMeta(m.Protocol, m.SessionID, m.Seq, m.StatusCode, m.PayloadLen, m.SuffixLen); err != nil {
			return nil, fmt.Errorf("%s original-path self-check: %w", tc.name, err)
		}
		out = append(out, segmentSessionCase{name: tc.name, meta: m, wire: wire})
	}
	return out, nil
}

func buildSegmentDataCases() ([]segmentDataCase, []segmentLECase, error) {
	dataCases := make([]segmentDataCase, 0, 20)
	plain := []struct {
		name string
		meta mieruprotocol.GoldvecDataMeta
	}{
		{"data-c2s-empty-mode-off", mieruprotocol.GoldvecDataMeta{Protocol: 6, TimestampMin: fixedSegmentTimestampMin + 10, SessionID: 0x01010101, Seq: 1, UnackSeq: 0, WindowSize: 1, Fragment: 0, PrefixLen: 0, PayloadLen: 0, SuffixLen: 0}},
		{"data-s2c-padding-mode-off", mieruprotocol.GoldvecDataMeta{Protocol: 7, TimestampMin: fixedSegmentTimestampMin + 11, SessionID: 0x02020202, Seq: 0x102, UnackSeq: 0x100, WindowSize: 4096, Fragment: 3, PrefixLen: 19, PayloadLen: 32768, SuffixLen: 37}},
		{"ack-c2s-uint16-payload-mode-off", mieruprotocol.GoldvecDataMeta{Protocol: 8, TimestampMin: fixedSegmentTimestampMin + 12, SessionID: 0x03030303, Seq: 0xffffffff, UnackSeq: 0xfffffffe, WindowSize: 65535, Fragment: 255, PrefixLen: 255, PayloadLen: 65535, SuffixLen: 254}},
		{"ack-s2c-mixed-mode-off", mieruprotocol.GoldvecDataMeta{Protocol: 9, TimestampMin: fixedSegmentTimestampMin + 13, SessionID: 0x04040404, Seq: 99, UnackSeq: 77, WindowSize: 0, Fragment: 1, PrefixLen: 7, PayloadLen: 31, SuffixLen: 11}},
	}
	for _, tc := range plain {
		wire := mieruprotocol.GoldvecMarshalDataMeta(tc.meta)
		decoded, err := mieruprotocol.GoldvecUnmarshalDataMeta(wire, tc.meta.TimestampMin)
		if err != nil {
			return nil, nil, fmt.Errorf("%s fixed-time wrapper unmarshal: %w", tc.name, err)
		}
		if decoded != tc.meta {
			return nil, nil, fmt.Errorf("%s fixed-time data round trip mismatch: got %+v want %+v", tc.name, decoded, tc.meta)
		}
		if err := mieruprotocol.GoldvecSelfCheckDataMeta(tc.meta); err != nil {
			return nil, nil, fmt.Errorf("%s original-path self-check: %w", tc.name, err)
		}
		dataCases = append(dataCases, segmentDataCase{name: tc.name, meta: tc.meta, wire: wire})
	}

	capacities := [4]int{4, 5, 6, 7}
	masks := [4]uint32{0x0f0f0f0f, 0x1f1f1f1f, 0x3f3f3f3f, 0x7f7f7f7f}
	rightRotations := [4]uint8{1, 5, 9, 15}
	leftRotations := [4]uint8{16, 48, 112, 240}
	directionNames := [2]string{"right", "left"}
	leCases := make([]segmentLECase, 0, 16)
	caseNo := 0
	for modeIndex := 0; modeIndex < 4; modeIndex++ {
		mode := uint8(modeIndex + 1)
		for direction := 0; direction < 2; direction++ {
			rotation := rightRotations[modeIndex]
			if direction == 1 {
				rotation = leftRotations[modeIndex]
			}
			for partial := 0; partial < 2; partial++ {
				tailName := "full"
				sourceLen := capacities[modeIndex] * 2
				if partial == 1 {
					tailName = "partial"
					sourceLen--
				}
				paddingBit := uint8((int(mode) + direction + partial) & 1)
				name := fmt.Sprintf("le%d-%s-%s-pad%d", capacities[modeIndex]*8, directionNames[direction], tailName, paddingBit)
				source := make([]byte, sourceLen)
				for i := range source {
					source[i] = byte(i*37 + int(mode)*29 + direction*11 + partial*7)
				}
				encoded, err := mieruprotocol.GoldvecEncodeLowEntropy(source, mode, masks[modeIndex], rotation, paddingBit)
				if err != nil {
					return nil, nil, fmt.Errorf("%s encode: %w", name, err)
				}
				decoded, err := mieruprotocol.GoldvecDecodeLowEntropy(encoded, len(source), mode, masks[modeIndex], rotation)
				if err != nil {
					return nil, nil, fmt.Errorf("%s decode: %w", name, err)
				}
				if !bytes.Equal(decoded, source) {
					return nil, nil, fmt.Errorf("%s low-entropy round trip mismatch", name)
				}
				if err := mieruprotocol.GoldvecSelfCheckLowEntropy(source, mode, masks[modeIndex], rotation, paddingBit); err != nil {
					return nil, nil, fmt.Errorf("%s original-path self-check: %w", name, err)
				}

				tag := make([]byte, 16)
				for i := range tag {
					tag[i] = byte(0xd0 + ((caseNo*13 + i*7) & 0x2f))
				}
				encodedWire := append(append([]byte(nil), encoded...), tag...)
				meta := mieruprotocol.GoldvecDataMeta{
					Protocol:           uint8(10 + (caseNo & 1)),
					LowEntropyMode:     mode,
					TimestampMin:       fixedSegmentTimestampMin + 20 + uint32(caseNo),
					SessionID:          0x50000000 + uint32(caseNo),
					Seq:                0x60000000 + uint32(caseNo*3),
					UnackSeq:           0x40000000 + uint32(caseNo),
					WindowSize:         uint16(128 + caseNo*17),
					Fragment:           uint8(caseNo % 4),
					PrefixLen:          uint8(3 + caseNo*7),
					PayloadLen:         uint16(len(encoded)),
					SuffixLen:          uint8(5 + caseNo*11),
					LowEntropyMask:     masks[modeIndex],
					ExtractedLen:       uint16(len(source)),
					LowEntropyRotation: rotation,
				}
				wire := mieruprotocol.GoldvecMarshalDataMeta(meta)
				decodedMeta, err := mieruprotocol.GoldvecUnmarshalDataMeta(wire, meta.TimestampMin)
				if err != nil {
					return nil, nil, fmt.Errorf("%s fixed-time metadata unmarshal: %w", name, err)
				}
				if decodedMeta != meta {
					return nil, nil, fmt.Errorf("%s fixed-time metadata round trip mismatch: got %+v want %+v", name, decodedMeta, meta)
				}
				if _, err := mieruprotocol.GoldvecUnmarshalDataMeta(wire, meta.TimestampMin+1); err != nil {
					return nil, nil, fmt.Errorf("%s timestamp +1 probe: %w", name, err)
				}
				if _, err := mieruprotocol.GoldvecUnmarshalDataMeta(wire, meta.TimestampMin+2); err == nil {
					return nil, nil, fmt.Errorf("%s timestamp +2 probe unexpectedly accepted", name)
				}
				if err := mieruprotocol.GoldvecSelfCheckDataMeta(meta); err != nil {
					return nil, nil, fmt.Errorf("%s original metadata-path self-check: %w", name, err)
				}

				dataMetaIndex := len(dataCases)
				dataCases = append(dataCases, segmentDataCase{name: name, meta: meta, wire: wire})
				leCases = append(leCases, segmentLECase{
					name:          name,
					dataMetaIndex: dataMetaIndex,
					mode:          mode,
					mask:          masks[modeIndex],
					rotation:      rotation,
					paddingBit:    paddingBit,
					source:        source,
					encodedWire:   encodedWire,
					encodedLen:    len(encoded),
				})
				caseNo++
			}
		}
	}
	return dataCases, leCases, nil
}

// segmentHexBlock keeps generated segment vectors free of trailing whitespace
// without rewriting the historical key/cipher vector formatting.
func (c *cWriter) segmentHexBlock(b []byte, indent string) {
	c.printf("{")
	for i, v := range b {
		if i%12 == 0 {
			c.printf("\n%s    ", indent)
		} else {
			c.printf(" ")
		}
		c.printf("0x%02x,", v)
	}
	c.printf("\n%s}", indent)
}

func writeSegmentSessionVectors(c *cWriter, cases []segmentSessionCase) {
	c.printf("static const gv_session_meta_vector_t goldvec_session_meta_vectors[%d] = {\n", len(cases))
	for _, tc := range cases {
		m := tc.meta
		c.printf("    { %s, %d, %dU, 0x%08xU, 0x%08xU, %d, %d, %d,\n", cString(tc.name), m.Protocol, m.TimestampMin, m.SessionID, m.Seq, m.StatusCode, m.PayloadLen, m.SuffixLen)
		c.printf("      /* wire */ ")
		c.segmentHexBlock(tc.wire, "      ")
		c.printf(" },\n")
	}
	c.printf("};\n\n")
}

func writeSegmentDataVectors(c *cWriter, cases []segmentDataCase) {
	c.printf("static const gv_data_meta_vector_t goldvec_data_meta_vectors[%d] = {\n", len(cases))
	for _, tc := range cases {
		m := tc.meta
		c.printf("    { %s, %d, %d, %dU, 0x%08xU, 0x%08xU, 0x%08xU, %d, %d, %d, %d, %d, 0x%08xU, %d, %d,\n",
			cString(tc.name), m.Protocol, m.LowEntropyMode, m.TimestampMin, m.SessionID, m.Seq, m.UnackSeq, m.WindowSize, m.Fragment, m.PrefixLen, m.PayloadLen, m.SuffixLen, m.LowEntropyMask, m.ExtractedLen, m.LowEntropyRotation)
		c.printf("      /* wire */ ")
		c.segmentHexBlock(tc.wire, "      ")
		c.printf(" },\n")
	}
	c.printf("};\n\n")
}

func writeSegmentLEVectors(c *cWriter, cases []segmentLECase) {
	for i, tc := range cases {
		c.printf("static const uint8_t gv_le_source_%d[%d] = ", i, len(tc.source))
		c.segmentHexBlock(tc.source, "")
		c.printf(";\n")
		c.printf("static const uint8_t gv_le_wire_%d[%d] = ", i, len(tc.encodedWire))
		c.segmentHexBlock(tc.encodedWire, "")
		c.printf(";\n")
	}
	c.printf("\nstatic const gv_low_entropy_vector_t goldvec_low_entropy_vectors[%d] = {\n", len(cases))
	for i, tc := range cases {
		c.printf("    { %s, %d, %d, 0x%08xU, %d, %d, gv_le_source_%d, %d, gv_le_wire_%d, %d, %d },\n",
			cString(tc.name), tc.dataMetaIndex, tc.mode, tc.mask, tc.rotation, tc.paddingBit, i, len(tc.source), i, tc.encodedLen, len(tc.encodedWire))
	}
	c.printf("};\n")
}

func cmdSegment(path string) error {
	sessionCases, err := buildSegmentSessionCases()
	if err != nil {
		return err
	}
	dataCases, leCases, err := buildSegmentDataCases()
	if err != nil {
		return err
	}
	scenarioCount := len(sessionCases) + len(dataCases)
	if scenarioCount < 25 {
		return fmt.Errorf("segment scenario count = %d, want at least 25", scenarioCount)
	}
	hostName, _ := os.Hostname()
	recommendedConsecutiveASCIILen := 24 + mierurng.FixedIntVH(17)
	lowEntropyPaddingBit := mierurng.FixedIntVH(2)
	if recommendedConsecutiveASCIILen != 24+mierurng.FixedIntV(17, hostName) ||
		lowEntropyPaddingBit != mierurng.FixedIntV(2, hostName) {
		return fmt.Errorf("hostname changed while generating FixedIntVH vectors")
	}

	c, done := newCWriter(path)
	defer done()
	c.printf("%s", segmentHeader)
	c.printf("static const size_t goldvec_segment_scenario_count = %d;\n", scenarioCount)
	c.printf(
		"static const gv_fixed_int_vh_vector_t goldvec_recommended_consecutive_ascii_len_vector = {\n    %s, %d,\n};\n",
		cString(hostName), recommendedConsecutiveASCIILen)
	c.printf(
		"static const gv_fixed_int_vh_vector_t goldvec_low_entropy_padding_bit_vector = {\n    %s, %d,\n};\n\n",
		cString(hostName), lowEntropyPaddingBit)
	writeSegmentSessionVectors(c, sessionCases)
	writeSegmentDataVectors(c, dataCases)
	writeSegmentLEVectors(c, leCases)
	return nil
}
