package main

import (
	"bytes"
	"fmt"
	"os"

	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mieruprotocol "github.com/enfein/mieru/v3/pkg/protocol"
)

const (
	streamUsername  = "goldvec-stream-user"
	streamPassword  = "goldvec-stream-password"
	streamSessionID = uint32(0x10203040)
	streamMTU       = 1500
	streamTarget    = "mux.goldvec.example"
	streamPort      = 8443
)

var streamClientChunks = [][]byte{
	[]byte("client stream payload one"),
	pattern(257),
}

// A payload larger than maxPDU makes the C sender emit two data segments. The
// stream-check command reads both through a real upstream client Session, then
// requires the C close request to produce EOF and a clean event-loop shutdown.
var streamServerPayload = pattern(32768 + 249)

const streamHeader = `/*
 * 黄金向量：mieru v3.36 StreamUnderlay 客户端到服务端完整线序。
 *
 * 本文件由 make vectors 生成，请勿手改。生成器通过注入私有源码副本的
 * wrapper，在 net.Pipe 两端运行真实 client/server StreamUnderlay：客户端
 * 打开固定 session、写 SOCKS 请求与两段数据并关闭；服务端从真实 Session
 * 回读同一字节流。每次 writeOneSegment 的原始边界一并记录。
 *
 * nonce、padding 与 metadata 时间来自真实上游路径，因此本向量每次重生成
 * 会变化；unix_sec 被记录，C 测试用它恢复对应三窗口密钥与 timestamp 验证。
 * make vectors 随后还会让 test_mux 用 C 消费 open+双段 client data，生成
 * open response+双段 server data+close 反向线序；goldvec stream-check 先让
 * 真实 Go client 写出 open/data，再解密完整反向线序并严格验证 EOF。
 */
#include "vectors.h"

`

func streamSocksRequest() ([]byte, error) {
	var buf bytes.Buffer
	req := &mierumodel.Request{
		Command: 1,
		DstAddr: mierumodel.AddrSpec{FQDN: streamTarget, Port: streamPort},
	}
	if err := req.WriteToSocks5(&buf); err != nil {
		return nil, fmt.Errorf("WriteToSocks5: %w", err)
	}
	return buf.Bytes(), nil
}

func cmdStream(path string) error {
	socksRequest, err := streamSocksRequest()
	if err != nil {
		return err
	}
	capture, err := mieruprotocol.GoldvecCaptureClientStream(
		streamUsername,
		streamPassword,
		streamSessionID,
		streamMTU,
		socksRequest,
		streamClientChunks,
	)
	if err != nil {
		return fmt.Errorf("upstream stream capture: %w", err)
	}
	if len(capture.Wire) == 0 || len(capture.SegmentLengths) == 0 {
		return fmt.Errorf("upstream stream capture is empty")
	}
	sum := 0
	for _, length := range capture.SegmentLengths {
		if length <= 0 {
			return fmt.Errorf("recorded invalid segment length %d", length)
		}
		sum += length
	}
	if sum != len(capture.Wire) {
		return fmt.Errorf("recorded segment lengths sum to %d, wire has %d bytes", sum, len(capture.Wire))
	}

	c, done := newCWriter(path)
	defer done()
	c.printf("%s", streamHeader)
	c.printf("static const uint8_t gv_stream_socks_request[%d] = ", len(socksRequest))
	c.segmentHexBlock(socksRequest, "")
	c.printf(";\n")
	for i, chunk := range streamClientChunks {
		c.printf("static const uint8_t gv_stream_client_data_%d[%d] = ", i, len(chunk))
		c.segmentHexBlock(chunk, "")
		c.printf(";\n")
	}
	c.printf("static const gv_stream_chunk_t gv_stream_client_chunks[%d] = {\n", len(streamClientChunks))
	for i, chunk := range streamClientChunks {
		c.printf("    { gv_stream_client_data_%d, %d },\n", i, len(chunk))
	}
	c.printf("};\n")
	c.printf("static const size_t gv_stream_segment_lengths[%d] = {", len(capture.SegmentLengths))
	for i, length := range capture.SegmentLengths {
		if i%8 == 0 {
			c.printf("\n    ")
		}
		c.printf("%d,", length)
		if i+1 < len(capture.SegmentLengths) && (i+1)%8 != 0 {
			c.printf(" ")
		}
	}
	c.printf("\n};\n")
	c.printf("static const uint8_t gv_stream_client_wire[%d] = ", len(capture.Wire))
	c.segmentHexBlock(capture.Wire, "")
	c.printf(";\n\n")
	c.printf("static const gv_stream_vector_t goldvec_stream_vector = {\n")
	c.printf("    %s, %s,\n", cString(streamUsername), cString(streamPassword))
	c.printf("    %dULL, 0x%08xU, %d,\n", capture.UnixSec, streamSessionID, streamMTU)
	c.printf("    %s, %d, %d,\n", cString(streamTarget), len(streamTarget), streamPort)
	c.printf("    gv_stream_socks_request, %d,\n", len(socksRequest))
	c.printf("    gv_stream_client_chunks, %d,\n", len(streamClientChunks))
	c.printf("    gv_stream_segment_lengths, %d,\n", len(capture.SegmentLengths))
	c.printf("    gv_stream_client_wire, %d,\n", len(capture.Wire))
	c.printf("};\n")
	return nil
}

func cmdStreamCheck(path string) error {
	wire, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read C server wire %s: %w", path, err)
	}
	socksRequest, err := streamSocksRequest()
	if err != nil {
		return err
	}
	if err := mieruprotocol.GoldvecVerifyServerStream(
		streamUsername,
		streamPassword,
		streamSessionID,
		streamMTU,
		socksRequest,
		streamClientChunks,
		wire,
		streamServerPayload,
	); err != nil {
		return fmt.Errorf("upstream client rejected C server wire: %w", err)
	}
	return nil
}
