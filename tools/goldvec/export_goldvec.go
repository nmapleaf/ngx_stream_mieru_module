//go:build ignore

// This source fragment is copied into a private mieru source tree by
// `make vectors`. The build tag keeps package protocol out of the goldvec
// command's package-main directory; the Makefile removes it from the copy.
package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
	"github.com/enfein/mieru/v3/pkg/mathext"
	"github.com/enfein/mieru/v3/pkg/protocol/serveruser"
)

// GoldvecSessionMeta is the exported, deterministic view of sessionStruct used
// only by the repository's golden-vector generator.
type GoldvecSessionMeta struct {
	Protocol     uint8
	TimestampMin uint32
	SessionID    uint32
	Seq          uint32
	StatusCode   uint8
	PayloadLen   uint16
	SuffixLen    uint8
}

// GoldvecDataMeta is the exported, deterministic view of dataAckStruct used
// only by the repository's golden-vector generator.
type GoldvecDataMeta struct {
	Protocol           uint8
	LowEntropyMode     uint8
	TimestampMin       uint32
	SessionID          uint32
	Seq                uint32
	UnackSeq           uint32
	WindowSize         uint16
	Fragment           uint8
	PrefixLen          uint8
	PayloadLen         uint16
	SuffixLen          uint8
	LowEntropyMask     uint32
	ExtractedLen       uint16
	LowEntropyRotation uint8
}

// GoldvecMarshalSessionMeta mirrors sessionStruct.Marshal byte for byte while
// accepting an explicit timestamp. Upstream files are never modified.
func GoldvecMarshalSessionMeta(protocol uint8, tsMin, sessionID, seq uint32, status uint8, payloadLen uint16, suffixLen uint8) []byte {
	b := make([]byte, MetadataLength)
	b[0] = protocol
	binary.BigEndian.PutUint32(b[2:], tsMin)
	binary.BigEndian.PutUint32(b[6:], sessionID)
	binary.BigEndian.PutUint32(b[10:], seq)
	b[14] = status
	binary.BigEndian.PutUint16(b[15:], payloadLen)
	b[17] = suffixLen
	return b
}

// GoldvecUnmarshalSessionMeta mirrors sessionStruct.Unmarshal while accepting
// an explicit current minute so fixed vectors remain reproducible.
func GoldvecUnmarshalSessionMeta(b []byte, nowMin uint32) (GoldvecSessionMeta, error) {
	var out GoldvecSessionMeta
	if len(b) != MetadataLength {
		return out, fmt.Errorf("input bytes: %d, want %d", len(b), MetadataLength)
	}
	if !openSessionRequest.Equals(b[0]) && !openSessionResponse.Equals(b[0]) && !closeSessionRequest.Equals(b[0]) && !closeSessionResponse.Equals(b[0]) {
		return out, fmt.Errorf("invalid protocol %d", b[0])
	}
	tsMin := binary.BigEndian.Uint32(b[2:])
	if !mathext.WithinRange(nowMin, tsMin, uint32(1)) {
		return out, fmt.Errorf("invalid timestamp %d", tsMin*60)
	}
	payloadLen := binary.BigEndian.Uint16(b[15:])
	if payloadLen > MaxSessionOpenPayload {
		return out, fmt.Errorf("payload size %d exceed maximum value %d", payloadLen, MaxSessionOpenPayload)
	}
	out = GoldvecSessionMeta{
		Protocol:     b[0],
		TimestampMin: tsMin,
		SessionID:    binary.BigEndian.Uint32(b[6:]),
		Seq:          binary.BigEndian.Uint32(b[10:]),
		StatusCode:   b[14],
		PayloadLen:   payloadLen,
		SuffixLen:    b[17],
	}
	return out, nil
}

// GoldvecMarshalDataMeta mirrors dataAckStruct.Marshal byte for byte while
// accepting an explicit timestamp.
func GoldvecMarshalDataMeta(m GoldvecDataMeta) []byte {
	b := make([]byte, MetadataLength)
	p := protocolType(m.Protocol)
	b[0] = m.Protocol
	if isLowEntropyProtocol(p) {
		b[1] = m.LowEntropyMode
	}
	binary.BigEndian.PutUint32(b[2:], m.TimestampMin)
	binary.BigEndian.PutUint32(b[6:], m.SessionID)
	binary.BigEndian.PutUint32(b[10:], m.Seq)
	binary.BigEndian.PutUint32(b[14:], m.UnackSeq)
	binary.BigEndian.PutUint16(b[18:], m.WindowSize)
	b[20] = m.Fragment
	b[21] = m.PrefixLen
	binary.BigEndian.PutUint16(b[22:], m.PayloadLen)
	b[24] = m.SuffixLen
	if isLowEntropyProtocol(p) {
		binary.BigEndian.PutUint32(b[25:], m.LowEntropyMask)
		binary.BigEndian.PutUint16(b[29:], m.ExtractedLen)
		b[31] = m.LowEntropyRotation
	}
	return b
}

// GoldvecUnmarshalDataMeta mirrors dataAckStruct.Unmarshal while accepting an
// explicit current minute.
func GoldvecUnmarshalDataMeta(b []byte, nowMin uint32) (GoldvecDataMeta, error) {
	var out GoldvecDataMeta
	if len(b) != MetadataLength {
		return out, fmt.Errorf("input bytes: %d, want %d", len(b), MetadataLength)
	}
	p := protocolType(b[0])
	if !isDataAckProtocol(p) {
		return out, fmt.Errorf("invalid protocol %d", b[0])
	}
	tsMin := binary.BigEndian.Uint32(b[2:])
	if !mathext.WithinRange(nowMin, tsMin, uint32(1)) {
		return out, fmt.Errorf("invalid timestamp %d", tsMin*60)
	}

	var mode uint8
	var mask uint32
	var extractedLen uint16
	var rotation uint8
	if isLowEntropyProtocol(p) {
		mode = b[1]
		mask = binary.BigEndian.Uint32(b[25:])
		extractedLen = binary.BigEndian.Uint16(b[29:])
		rotation = b[31]
		candidate := &dataAckStruct{
			baseStruct:             baseStruct{protocol: b[0]},
			lowEntropyMode:         mode,
			payloadLen:             binary.BigEndian.Uint16(b[22:]),
			lowEntropyMask:         mask,
			extractedPayloadLen:    extractedLen,
			lowEntropyMaskRotation: rotation,
		}
		if err := validateLowEntropyDataAckMetadata(candidate); err != nil {
			return out, err
		}
	}

	out = GoldvecDataMeta{
		Protocol:           uint8(p),
		LowEntropyMode:     mode,
		TimestampMin:       tsMin,
		SessionID:          binary.BigEndian.Uint32(b[6:]),
		Seq:                binary.BigEndian.Uint32(b[10:]),
		UnackSeq:           binary.BigEndian.Uint32(b[14:]),
		WindowSize:         binary.BigEndian.Uint16(b[18:]),
		Fragment:           b[20],
		PrefixLen:          b[21],
		PayloadLen:         binary.BigEndian.Uint16(b[22:]),
		SuffixLen:          b[24],
		LowEntropyMask:     mask,
		ExtractedLen:       extractedLen,
		LowEntropyRotation: rotation,
	}
	return out, nil
}

// GoldvecEncodeLowEntropy and GoldvecDecodeLowEntropy expose the exact upstream
// codec implementation from the private source copy.
func GoldvecEncodeLowEntropy(src []byte, mode uint8, halfMask uint32, rotation, paddingBit uint8) ([]byte, error) {
	return encodeLowEntropyPayloadWithPaddingBit(
		src,
		appctlpb.LowEntropyMode(mode),
		halfMask,
		appctlpb.LowEntropyMaskRotation(rotation),
		paddingBit,
	)
}

func GoldvecDecodeLowEntropy(encoded []byte, extractedLen int, mode uint8, halfMask uint32, rotation uint8) ([]byte, error) {
	return decodeLowEntropyPayload(
		encoded,
		extractedLen,
		appctlpb.LowEntropyMode(mode),
		halfMask,
		appctlpb.LowEntropyMaskRotation(rotation),
	)
}

// GoldvecSelfCheckSessionMeta verifies one field set against the original
// timestamp-writing Marshal and original current-time Unmarshal paths.
func GoldvecSelfCheckSessionMeta(protocol uint8, sessionID, seq uint32, status uint8, payloadLen uint16, suffixLen uint8) error {
	originalMeta := &sessionStruct{
		baseStruct: baseStruct{protocol: protocol},
		sessionID:  sessionID,
		seq:        seq,
		statusCode: status,
		payloadLen: payloadLen,
		suffixLen:  suffixLen,
	}
	originalWire := originalMeta.Marshal()
	tsMin := binary.BigEndian.Uint32(originalWire[2:])
	wrapperWire := GoldvecMarshalSessionMeta(protocol, tsMin, sessionID, seq, status, payloadLen, suffixLen)
	if !bytes.Equal(wrapperWire, originalWire) {
		return fmt.Errorf("session wrapper Marshal differs from original Marshal")
	}
	var decoded sessionStruct
	if err := decoded.Unmarshal(wrapperWire); err != nil {
		return fmt.Errorf("session wrapper wire rejected by original Unmarshal: %w", err)
	}
	return nil
}

// GoldvecSelfCheckDataMeta performs the equivalent original-path probe for one
// data/ack field set.
func GoldvecSelfCheckDataMeta(m GoldvecDataMeta) error {
	originalMeta := &dataAckStruct{
		baseStruct:             baseStruct{protocol: m.Protocol},
		lowEntropyMode:         m.LowEntropyMode,
		sessionID:              m.SessionID,
		seq:                    m.Seq,
		unAckSeq:               m.UnackSeq,
		windowSize:             m.WindowSize,
		fragment:               m.Fragment,
		prefixLen:              m.PrefixLen,
		payloadLen:             m.PayloadLen,
		suffixLen:              m.SuffixLen,
		lowEntropyMask:         m.LowEntropyMask,
		extractedPayloadLen:    m.ExtractedLen,
		lowEntropyMaskRotation: m.LowEntropyRotation,
	}
	originalWire := originalMeta.Marshal()
	probe := m
	probe.TimestampMin = binary.BigEndian.Uint32(originalWire[2:])
	wrapperWire := GoldvecMarshalDataMeta(probe)
	if !bytes.Equal(wrapperWire, originalWire) {
		return fmt.Errorf("data wrapper Marshal differs from original Marshal")
	}
	var decoded dataAckStruct
	if err := decoded.Unmarshal(wrapperWire); err != nil {
		return fmt.Errorf("data wrapper wire rejected by original Unmarshal: %w", err)
	}
	return nil
}

// GoldvecSelfCheckLowEntropy ensures wrapper output traverses the original
// decoder and returns the exact source bytes.
func GoldvecSelfCheckLowEntropy(src []byte, mode uint8, halfMask uint32, rotation, paddingBit uint8) error {
	encoded, err := GoldvecEncodeLowEntropy(src, mode, halfMask, rotation, paddingBit)
	if err != nil {
		return err
	}
	decoded, err := decodeLowEntropyPayload(
		encoded,
		len(src),
		appctlpb.LowEntropyMode(mode),
		halfMask,
		appctlpb.LowEntropyMaskRotation(rotation),
	)
	if err != nil {
		return fmt.Errorf("wrapper output rejected by original low-entropy decoder: %w", err)
	}
	if !bytes.Equal(decoded, src) {
		return fmt.Errorf("original low-entropy decoder did not recover wrapper input")
	}
	return nil
}

// GoldvecStreamCapture records one real client StreamUnderlay exchange. Wire is
// the concatenated client-to-server byte stream and SegmentLengths preserves
// every writeOneSegment wire boundary observed by the recording connection.
type GoldvecStreamCapture struct {
	Wire           []byte
	SegmentLengths []int
	UnixSec        int64
}

type goldvecRecordingConn struct {
	net.Conn
	mu          sync.Mutex
	writes      [][]byte
	writeEvents chan<- struct{}
}

func (c *goldvecRecordingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		copyOfWrite := append([]byte(nil), p[:n]...)
		c.mu.Lock()
		c.writes = append(c.writes, copyOfWrite)
		c.mu.Unlock()
		if c.writeEvents != nil {
			c.writeEvents <- struct{}{}
		}
	}
	return n, err
}

func (c *goldvecRecordingConn) snapshot() ([]byte, []int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var wire []byte
	lengths := make([]int, 0, len(c.writes))
	for _, write := range c.writes {
		wire = append(wire, write...)
		lengths = append(lengths, len(write))
	}
	return wire, lengths
}

func goldvecUserRegistry(username, password string) *serveruser.Registry {
	nameCopy := username
	passwordCopy := password
	registry := &serveruser.Registry{}
	registry.SetUsers(map[string]*appctlpb.User{
		username: {
			Name:     &nameCopy,
			Password: &passwordCopy,
		},
	})
	return registry
}

// GoldvecCaptureClientStream drives the upstream Session and StreamUnderlay on
// both ends of net.Pipe. The server-side Session is read back through the real
// underlay dispatch path, so generation fails unless the recorded wire opens
// the requested session and reproduces the exact application byte stream.
func GoldvecCaptureClientStream(username, password string, sessionID uint32, mtu int, socksRequest []byte, dataChunks [][]byte) (GoldvecStreamCapture, error) {
	var capture GoldvecStreamCapture
	if username == "" || password == "" || sessionID == 0 || len(socksRequest) == 0 {
		return capture, fmt.Errorf("invalid stream capture parameters")
	}

	credential := cipher.HashPassword([]byte(password), []byte(username))
	block, err := cipher.BlockCipherFromPassword(credential, false)
	if err != nil {
		return capture, fmt.Errorf("BlockCipherFromPassword: %w", err)
	}
	block.SetBlockContext(cipher.BlockContext{UserName: username})

	clientPipe, serverPipe := net.Pipe()
	recorder := &goldvecRecordingConn{Conn: clientPipe}
	client := &StreamUnderlay{
		baseUnderlay:       *newBaseUnderlay(true, mtu, nil),
		conn:               recorder,
		block:              block,
		sessionCleanTicker: time.NewTicker(time.Hour),
	}
	registry := goldvecUserRegistry(username, password)
	server := &StreamUnderlay{
		baseUnderlay:       *newBaseUnderlay(false, mtu, nil),
		conn:               serverPipe,
		sessionCleanTicker: time.NewTicker(time.Hour),
		serverUsers:        registry,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		_ = clientPipe.Close()
		_ = serverPipe.Close()
		_ = client.Close()
		_ = server.Close()
	}()

	clientLoopErr := make(chan error, 1)
	serverLoopErr := make(chan error, 1)
	go func() { clientLoopErr <- client.RunEventLoop(ctx) }()
	go func() { serverLoopErr <- server.RunEventLoop(ctx) }()

	clientSession := NewSession(sessionID, true, mtu, nil, nil)
	if err := client.AddSession(clientSession, nil); err != nil {
		return capture, fmt.Errorf("client AddSession: %w", err)
	}
	capture.UnixSec = time.Now().Unix()
	if n, err := clientSession.Write(socksRequest); err != nil || n != len(socksRequest) {
		return capture, fmt.Errorf("client socks Write = (%d, %v), want (%d, nil)", n, err, len(socksRequest))
	}

	acceptedCh := make(chan net.Conn, 1)
	acceptErrCh := make(chan error, 1)
	go func() {
		conn, err := server.Accept()
		if err != nil {
			acceptErrCh <- err
			return
		}
		acceptedCh <- conn
	}()
	var accepted net.Conn
	select {
	case accepted = <-acceptedCh:
	case err := <-acceptErrCh:
		return capture, fmt.Errorf("server Accept: %w", err)
	case err := <-serverLoopErr:
		return capture, fmt.Errorf("server event loop before Accept: %w", err)
	case <-time.After(5 * time.Second):
		return capture, fmt.Errorf("server Accept timed out")
	}

	for i, chunk := range dataChunks {
		if len(chunk) == 0 {
			return capture, fmt.Errorf("data chunk %d is empty", i)
		}
		if n, err := clientSession.Write(chunk); err != nil || n != len(chunk) {
			return capture, fmt.Errorf("client data Write %d = (%d, %v), want (%d, nil)", i, n, err, len(chunk))
		}
	}

	want := append([]byte(nil), socksRequest...)
	for _, chunk := range dataChunks {
		want = append(want, chunk...)
	}
	got := make([]byte, len(want))
	_ = accepted.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(accepted, got); err != nil {
		return capture, fmt.Errorf("server Session readback: %w", err)
	}
	if !bytes.Equal(got, want) {
		return capture, fmt.Errorf("server Session readback differs from client writes")
	}
	_ = accepted.SetReadDeadline(time.Time{})

	if err := clientSession.Close(); err != nil {
		return capture, fmt.Errorf("client Session Close: %w", err)
	}
	_ = accepted.SetReadDeadline(time.Now().Add(5 * time.Second))
	one := make([]byte, 1)
	if n, err := accepted.Read(one); n != 0 || err != io.EOF {
		return capture, fmt.Errorf("server Session close read = (%d, %v), want (0, EOF)", n, err)
	}
	capture.Wire, capture.SegmentLengths = recorder.snapshot()
	if len(capture.SegmentLengths) < len(dataChunks)+2 {
		return capture, fmt.Errorf("recorded %d stream segments, want at least %d", len(capture.SegmentLengths), len(dataChunks)+2)
	}
	return capture, nil
}

func goldvecWaitForClientWrite(writeEvents <-chan struct{}, loopErr <-chan error, label string) error {
	select {
	case <-writeEvents:
		return nil
	case err := <-loopErr:
		return fmt.Errorf("client event loop before %s write: %w", label, err)
	case <-time.After(5 * time.Second):
		return fmt.Errorf("client %s write timed out", label)
	}
}

func goldvecVerifyServerStreamWithBlock(block cipher.BlockCipher, username string, sessionID uint32, mtu int, socksRequest []byte, clientData [][]byte, wire, expectedData []byte) error {
	block.SetBlockContext(cipher.BlockContext{UserName: username})
	clientPipe, writerPipe := net.Pipe()
	writeEvents := make(chan struct{}, len(clientData)+2)
	recorder := &goldvecRecordingConn{Conn: clientPipe, writeEvents: writeEvents}
	client := &StreamUnderlay{
		baseUnderlay:       *newBaseUnderlay(true, mtu, nil),
		conn:               recorder,
		block:              block,
		sessionCleanTicker: time.NewTicker(time.Hour),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		_ = clientPipe.Close()
		_ = writerPipe.Close()
		_ = client.Close()
	}()

	loopErr := make(chan error, 1)
	go func() { loopErr <- client.RunEventLoop(ctx) }()
	outboundDrainErr := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, writerPipe)
		outboundDrainErr <- err
	}()

	clientSession := NewSession(sessionID, true, mtu, nil, nil)
	if err := client.AddSession(clientSession, nil); err != nil {
		return fmt.Errorf("client AddSession: %w", err)
	}
	if n, err := clientSession.Write(socksRequest); err != nil || n != len(socksRequest) {
		return fmt.Errorf("client open Write = (%d, %v), want (%d, nil)", n, err, len(socksRequest))
	}
	if err := goldvecWaitForClientWrite(writeEvents, loopErr, "open"); err != nil {
		return err
	}
	for i, data := range clientData {
		if len(data) == 0 {
			return fmt.Errorf("client data %d is empty", i)
		}
		if n, err := clientSession.Write(data); err != nil || n != len(data) {
			return fmt.Errorf("client data Write %d = (%d, %v), want (%d, nil)", i, n, err, len(data))
		}
		if err := goldvecWaitForClientWrite(writeEvents, loopErr, fmt.Sprintf("data %d", i)); err != nil {
			return err
		}
	}

	writeErr := make(chan error, 1)
	go func() {
		n, err := writerPipe.Write(wire)
		if err == nil && n != len(wire) {
			err = io.ErrShortWrite
		}
		writeErr <- err
	}()
	readResult := make(chan error, 1)
	got := make([]byte, len(expectedData))
	go func() {
		_, err := io.ReadFull(clientSession, got)
		readResult <- err
	}()

	select {
	case err := <-readResult:
		if err != nil {
			return fmt.Errorf("client Session data read: %w", err)
		}
	case err := <-loopErr:
		return fmt.Errorf("client event loop while reading data: %w", err)
	case <-time.After(5 * time.Second):
		return fmt.Errorf("client Session data read timed out")
	}
	if !bytes.Equal(got, expectedData) {
		return fmt.Errorf("client Session readback differs from expected server data")
	}

	if err := clientSession.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return fmt.Errorf("client Session SetReadDeadline: %w", err)
	}
	one := make([]byte, 1)
	if n, err := clientSession.Read(one); n != 0 || err != io.EOF {
		return fmt.Errorf("client Session close read = (%d, %v), want (0, EOF)", n, err)
	}
	select {
	case err := <-writeErr:
		if err != nil {
			return fmt.Errorf("write complete server wire: %w", err)
		}
	case <-time.After(5 * time.Second):
		return fmt.Errorf("complete server wire was not consumed")
	}

	if err := client.Close(); err != nil {
		return fmt.Errorf("client underlay Close: %w", err)
	}
	// Close the test transport after the underlay has marked itself done. This
	// wakes RunEventLoop if it already entered the next net.Pipe read; the done
	// check must then turn that transport error into a clean nil shutdown.
	if err := clientPipe.Close(); err != nil {
		return fmt.Errorf("client transport Close: %w", err)
	}
	select {
	case err := <-loopErr:
		if err != nil {
			return fmt.Errorf("client event loop shutdown: %w", err)
		}
	case <-time.After(5 * time.Second):
		return fmt.Errorf("client event loop did not stop")
	}
	select {
	case err := <-outboundDrainErr:
		if err != nil {
			return fmt.Errorf("drain client wire: %w", err)
		}
	case <-time.After(5 * time.Second):
		return fmt.Errorf("client wire drain did not stop")
	}
	return nil
}

// GoldvecVerifyServerStream performs a complete real-client lifecycle: the Go
// Session writes its open request and client data first, consumes all C server
// data, observes EOF from the C close request, and shuts down the event loop
// without error. The generator and C verifier can straddle a two-minute key
// rotation boundary, so each of the client's three live key windows is tried.
func GoldvecVerifyServerStream(username, password string, sessionID uint32, mtu int, socksRequest []byte, clientData [][]byte, wire, expectedData []byte) error {
	if username == "" || password == "" || sessionID == 0 || len(socksRequest) == 0 || len(wire) == 0 || len(expectedData) == 0 {
		return fmt.Errorf("invalid stream verification parameters")
	}
	credential := cipher.HashPassword([]byte(password), []byte(username))
	blocks, err := cipher.BlockCipherListFromPassword(credential, false)
	if err != nil {
		return fmt.Errorf("BlockCipherListFromPassword: %w", err)
	}
	var failures []string
	for i, block := range blocks {
		if err := goldvecVerifyServerStreamWithBlock(block, username, sessionID, mtu, socksRequest, clientData, wire, expectedData); err == nil {
			return nil
		} else {
			failures = append(failures, fmt.Sprintf("window %d: %v", i, err))
		}
	}
	return fmt.Errorf("all client key windows rejected C wire: %v", failures)
}

// GoldvecPacket records inputs, not generation-machine key/hostname scalars.
// Meta and Payload are expectations verified through original Unmarshal/parse.
type GoldvecPacket struct {
	Name                                       string
	UnixSec                                    int64
	MTU                                        int
	Wire, Meta, Payload, Nonce, Prefix, Suffix []byte
	PaddingBit                                 uint8
	Captured                                   bool
}

func goldvecPacketBlock(username, password string) (cipher.BlockCipher, error) {
	b, err := cipher.BlockCipherFromPassword(cipher.HashPassword([]byte(password), []byte(username)), true)
	if err == nil {
		b.SetBlockContext(cipher.BlockContext{UserName: username})
	}
	return b, err
}

// Original decrypt + original timestamp-validating Unmarshal + original UDP
// parse, without direction/replay/dispatch (the synthetic matrix is bidirectional).
func goldvecParsePacket(block cipher.BlockCipher, wire []byte) ([]byte, []byte, error) {
	if len(wire) < packetNonHeaderPosition {
		return nil, nil, fmt.Errorf("short packet")
	}
	meta, err := block.Decrypt(wire[:packetNonHeaderPosition])
	if err != nil {
		return nil, nil, err
	}
	u := &PacketUnderlay{}
	var seg *segment
	if isSessionProtocol(protocolType(meta[0])) {
		ss := &sessionStruct{}
		if err = ss.Unmarshal(meta); err == nil {
			semantic := GoldvecMarshalSessionMeta(ss.protocol, ss.timestamp, ss.sessionID, ss.seq, ss.statusCode, ss.payloadLen, ss.suffixLen)
			if !bytes.Equal(semantic, meta) {
				return nil, nil, fmt.Errorf("original session Unmarshal field mismatch")
			}
			seg, err = u.parseSessionSegment(ss, wire[:24], wire[72:], block)
		}
	} else {
		das := &dataAckStruct{}
		if err = das.Unmarshal(meta); err == nil {
			semantic := GoldvecMarshalDataMeta(GoldvecDataMeta{
				Protocol: das.protocol, TimestampMin: das.timestamp,
				SessionID: das.sessionID, Seq: das.seq, UnackSeq: das.unAckSeq,
				WindowSize: das.windowSize, Fragment: das.fragment,
				PrefixLen: das.prefixLen, PayloadLen: das.payloadLen, SuffixLen: das.suffixLen,
				LowEntropyMode: das.lowEntropyMode, LowEntropyMask: das.lowEntropyMask,
				ExtractedLen: das.extractedPayloadLen, LowEntropyRotation: das.lowEntropyMaskRotation,
			})
			if !bytes.Equal(semantic, meta) {
				return nil, nil, fmt.Errorf("original data Unmarshal field mismatch")
			}
			seg, err = u.parseDataAckSegment(das, wire[:24], wire[72:], block)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	return meta, seg.payload, nil
}

// GoldvecCheckMalformedPacket requires authenticated metadata but a packet
// rejected by the original parser. This also prevents a broken negative fixture
// from passing merely because its recorded credentials cannot decrypt it.
func GoldvecCheckMalformedPacket(username, password string, wire []byte) error {
	blocks, err := cipher.BlockCipherListFromPassword(cipher.HashPassword([]byte(password), []byte(username)), true)
	if err != nil {
		return err
	}
	if len(wire) < 72 {
		return fmt.Errorf("negative packet must retain metadata")
	}
	for _, block := range blocks {
		if _, err := block.Decrypt(wire[:72]); err != nil {
			continue
		}
		if _, _, err := goldvecParsePacket(block, wire); err == nil {
			return fmt.Errorf("original parser accepted negative packet")
		}
		return nil
	}
	return fmt.Errorf("no live key authenticates negative metadata")
}

func goldvecPacketInputs(p *GoldvecPacket) {
	p.Nonce = append([]byte(nil), p.Wire[:24]...)
	prefix, suffix := 0, int(p.Meta[17])
	if isDataAckProtocol(protocolType(p.Meta[0])) {
		prefix, suffix = int(p.Meta[21]), int(p.Meta[24])
	}
	p.Prefix = append([]byte(nil), p.Wire[72:72+prefix]...)
	p.Suffix = append([]byte(nil), p.Wire[len(p.Wire)-suffix:]...)
}

// GoldvecSyntheticPacket is deterministic for its explicit arguments and block
// key window. Nonce/padding are generated here and returned as recorded inputs.
// Each output must pass the *original* decrypt/Unmarshal/parse before returning.
func GoldvecSyntheticPacket(username, password, name string, unixSec int64, serial int, protocol, mode, rotation uint8, prefixLen, suffixLen, payloadLen, mtu int) (GoldvecPacket, error) {
	p := GoldvecPacket{Name: name, MTU: mtu, UnixSec: unixSec, PaddingBit: uint8(serial & 1)}
	block, err := goldvecPacketBlock(username, password)
	if err != nil {
		return p, err
	}
	p.Payload = make([]byte, payloadLen)
	for i := range p.Payload {
		p.Payload[i] = byte(i*37 + serial*11)
	}
	nonce := make([]byte, 24)
	for i := range nonce {
		nonce[i] = byte(serial*17 + i*7)
	}
	body := []byte(nil)
	if payloadLen > 0 {
		body = make([]byte, payloadLen+16)
		if err := block.EncryptWithNonce(body[:0], nonce, p.Payload); err != nil {
			return p, err
		}
	}
	if isSessionProtocol(protocolType(protocol)) {
		if prefixLen != 0 {
			return p, fmt.Errorf("session prefix")
		}
		ss := &sessionStruct{baseStruct: baseStruct{protocol: protocol}, sessionID: 0x12340000 + uint32(serial), seq: 0x87650000 + uint32(serial), statusCode: uint8(serial % 2), payloadLen: uint16(payloadLen), suffixLen: uint8(suffixLen)}
		p.Meta = ss.Marshal()
	} else {
		das := &dataAckStruct{baseStruct: baseStruct{protocol: protocol}, sessionID: 0x12340000 + uint32(serial), seq: 0x87650000 + uint32(serial), unAckSeq: 0x76540000 + uint32(serial), windowSize: uint16(123 + serial), fragment: uint8(serial % 4), prefixLen: uint8(prefixLen), suffixLen: uint8(suffixLen), payloadLen: uint16(payloadLen)}
		if isLowEntropyProtocol(protocolType(protocol)) {
			masks := [4]uint32{0x0f0f0f0f, 0x1f1f1f1f, 0x3f3f3f3f, 0x7f7f7f7f}
			if mode < 1 || mode > 4 {
				return p, fmt.Errorf("invalid mode")
			}
			das.lowEntropyMode, das.lowEntropyMask, das.lowEntropyMaskRotation = mode, masks[mode-1], rotation
			das.extractedPayloadLen = uint16(payloadLen)
			if payloadLen > 0 {
				encoded, err := encodeLowEntropyPayloadWithPaddingBit(body[:payloadLen], appctlpb.LowEntropyMode(mode), das.lowEntropyMask, appctlpb.LowEntropyMaskRotation(rotation), p.PaddingBit)
				if err != nil {
					return p, err
				}
				das.payloadLen = uint16(len(encoded))
				body = append(encoded, body[payloadLen:]...)
			}
		}
		p.Meta = das.Marshal()
	}
	// Only the timestamp is parameterized; all other bytes came from the
	// original Marshal. Original Unmarshal below validates this recorded time.
	binary.BigEndian.PutUint32(p.Meta[2:], uint32(unixSec/60))
	p.Wire = make([]byte, 72)
	copy(p.Wire, nonce)
	if err := block.EncryptWithNonce(p.Wire[24:24], nonce, p.Meta); err != nil {
		return p, err
	}
	for i := 0; i < prefixLen; i++ {
		p.Wire = append(p.Wire, byte(0xa0+serial+i))
	}
	p.Wire = append(p.Wire, body...)
	for i := 0; i < suffixLen; i++ {
		p.Wire = append(p.Wire, byte(0x50+serial+i))
	}
	meta, plain, err := goldvecParsePacket(block, p.Wire)
	if err != nil {
		return p, fmt.Errorf("%s original readback: %w", name, err)
	}
	if !bytes.Equal(meta, p.Meta) || !bytes.Equal(plain, p.Payload) {
		return p, fmt.Errorf("%s original readback mismatch", name)
	}
	goldvecPacketInputs(&p)
	return p, nil
}

type goldvecRecordingPacketConn struct {
	net.PacketConn
	mu       sync.Mutex
	packets  []GoldvecPacket
	received []GoldvecPacket
}

func (c *goldvecRecordingPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if err == nil {
		c.mu.Lock()
		c.received = append(c.received, GoldvecPacket{Wire: append([]byte(nil), b[:n]...)})
		c.mu.Unlock()
	}
	return n, addr, err
}

func (c *goldvecRecordingPacketConn) receivedSnapshot() []GoldvecPacket {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]GoldvecPacket(nil), c.received...)
}

func (c *goldvecRecordingPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	// Hold the lock across WriteTo: snapshot cannot race the successful write's
	// recording even when the peer has already acknowledged or closed.
	c.mu.Lock()
	defer c.mu.Unlock()
	n, err := c.PacketConn.WriteTo(b, addr)
	if err == nil && n == len(b) {
		c.packets = append(c.packets, GoldvecPacket{Wire: append([]byte(nil), b...), UnixSec: time.Now().Unix(), MTU: 1500, Captured: true})
	}
	return n, err
}

func (c *goldvecRecordingPacketConn) snapshot() []GoldvecPacket {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]GoldvecPacket(nil), c.packets...)
}

func goldvecUDPPair() (*net.UDPConn, *net.UDPConn, error) {
	a, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, nil, err
	}
	b, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		a.Close()
		return nil, nil, err
	}
	return a, b, nil
}

// GoldvecCaptureClientPackets runs real Session/PacketUnderlay peers over UDP
// loopback. It verifies application readback and an ACK before closing, then
// returns every raw client WriteTo, including any legitimate retransmission.
func GoldvecCaptureClientPackets(username, password string, sessionID uint32, chunks [][]byte) ([]GoldvecPacket, error) {
	block, err := goldvecPacketBlock(username, password)
	if err != nil {
		return nil, err
	}
	a, b, err := goldvecUDPPair()
	if err != nil {
		return nil, err
	}
	cr := &goldvecRecordingPacketConn{PacketConn: a}
	sr := &goldvecRecordingPacketConn{PacketConn: b}
	client := &PacketUnderlay{baseUnderlay: *newBaseUnderlay(true, 1500, nil), conn: cr, serverAddr: b.LocalAddr(), block: block, sessionCleanTicker: time.NewTicker(time.Hour)}
	server := &PacketUnderlay{baseUnderlay: *newBaseUnderlay(false, 1500, nil), conn: sr, serverUsers: goldvecUserRegistry(username, password), sessionCleanTicker: time.NewTicker(time.Hour)}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); a.Close(); b.Close(); client.Close(); server.Close() }()
	loops := make(chan error, 2)
	go func() { loops <- client.RunEventLoop(ctx) }()
	go func() { loops <- server.RunEventLoop(ctx) }()
	cs := NewSession(sessionID, true, 1500, nil, nil)
	if err := client.AddSession(cs, nil); err != nil {
		return nil, err
	}
	if len(chunks) < 3 {
		return nil, fmt.Errorf("need open and two data chunks")
	}
	if n, err := cs.Write(chunks[0]); err != nil || n != len(chunks[0]) {
		return nil, fmt.Errorf("open write: %d %v", n, err)
	}
	accepted := make(chan net.Conn, 1)
	go func() { conn, _ := server.Accept(); accepted <- conn }()
	var ss net.Conn
	select {
	case ss = <-accepted:
		if ss == nil {
			return nil, fmt.Errorf("accept closed")
		}
	case err := <-loops:
		return nil, fmt.Errorf("event loop before accept: %v", err)
	case <-time.After(5 * time.Second):
		return nil, fmt.Errorf("packet accept timeout")
	}
	for i, chunk := range chunks {
		if i > 0 {
			if n, err := cs.Write(chunk); err != nil || n != len(chunk) {
				return nil, fmt.Errorf("data write: %d %v", n, err)
			}
		}
		got := make([]byte, len(chunk))
		ss.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(ss, got); err != nil {
			return nil, fmt.Errorf("server readback %d: %w", i, err)
		}
		if !bytes.Equal(got, chunk) {
			return nil, fmt.Errorf("server readback %d mismatch", i)
		}
	}
	// Require a real ACK received by the client transport, not merely emitted
	// by the server. Do not inspect concurrent Session trees.
	deadline := time.Now().Add(5 * time.Second)
	acked := false
	for !acked && time.Now().Before(deadline) {
		for _, p := range cr.receivedSnapshot() {
			meta, _, err := goldvecParsePacket(block, p.Wire)
			if err != nil {
				return nil, err
			}
			if meta[0] == uint8(ackServerToClient) && binary.BigEndian.Uint32(meta[14:]) >= uint32(len(chunks)) {
				acked = true
			}
		}
		if !acked {
			time.Sleep(time.Millisecond)
		}
	}
	if !acked {
		return nil, fmt.Errorf("server ACK timeout")
	}
	if err := cs.Close(); err != nil {
		return nil, err
	}
	ss.SetReadDeadline(time.Now().Add(5 * time.Second))
	one := make([]byte, 1)
	if n, err := ss.Read(one); n != 0 || err != io.EOF {
		return nil, fmt.Errorf("server close read = %d,%v", n, err)
	}
	packets := cr.snapshot()
	seen := make([]bool, len(chunks))
	var lastAckSeq uint32
	haveAck := false
	closed := false
	for i := range packets {
		p := &packets[i]
		p.Name = fmt.Sprintf("capture-%s-%d", username, i)
		p.Meta, p.Payload, err = goldvecParsePacket(block, p.Wire)
		if err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint32(p.Meta[6:]) != sessionID {
			return nil, fmt.Errorf("captured session mismatch")
		}
		seq := binary.BigEndian.Uint32(p.Meta[10:])
		switch protocolType(p.Meta[0]) {
		case openSessionRequest, dataClientToServer:
			if int(seq) >= len(chunks) || !bytes.Equal(p.Payload, chunks[seq]) {
				return nil, fmt.Errorf("captured payload/seq mismatch: %d", seq)
			}
			if (seq == 0) != (p.Meta[0] == uint8(openSessionRequest)) {
				return nil, fmt.Errorf("captured protocol mismatch")
			}
			seen[seq] = true
		case closeSessionRequest, closeSessionResponse:
			// Each chunk consumes one nextSend value (open=0, data=1...).
			// This harness initiates cs.Close only after the peer ACKs all
			// chunks; the peer has no independent application close. Thus
			// our request allocates len(chunks). A competing peer request
			// can make inputClose allocate len(chunks)+1 for our response.
			// Close queues its request whereas inputClose outputs directly:
			// do not infer allocation order from capture order, and accept
			// repeated requests with the original sequence (retransmission).
			wantSeq := uint32(len(chunks))
			if protocolType(p.Meta[0]) == closeSessionResponse {
				wantSeq++
			}
			if len(p.Payload) != 0 || binary.BigEndian.Uint16(p.Meta[15:]) != 0 || p.Meta[14] != uint8(statusOK) || seq != wantSeq {
				return nil, fmt.Errorf("captured close protocol %d: status=%d payload=%d metadataPayload=%d seq=%d, want statusOK/empty/seq=%d", p.Meta[0], p.Meta[14], len(p.Payload), binary.BigEndian.Uint16(p.Meta[15:]), seq, wantSeq)
			}
			if protocolType(p.Meta[0]) == closeSessionRequest {
				closed = true
			}
		case ackClientToServer:
			// dataAckStruct has no status field: bytes 14-17 are unAckSeq.
			// nextSend-1 references an allocated payload sequence; retries
			// do not advance it. Use the preceding capture, not fixed timing.
			if len(p.Payload) != 0 || binary.BigEndian.Uint16(p.Meta[22:]) != 0 {
				return nil, fmt.Errorf("captured ack payload=%d metadataPayload=%d, want empty", len(p.Payload), binary.BigEndian.Uint16(p.Meta[22:]))
			}
			if uint64(seq) >= uint64(len(seen)) || !seen[seq] || (haveAck && seq < lastAckSeq) {
				return nil, fmt.Errorf("captured ack seq=%d lastAckSeq=%d haveAck=%t, want previously sent payload seq and nondecreasing ACK seq", seq, lastAckSeq, haveAck)
			}
			lastAckSeq, haveAck = seq, true
		default:
			return nil, fmt.Errorf("unexpected captured protocol %d", p.Meta[0])
		}
		goldvecPacketInputs(p)
	}
	for _, ok := range seen {
		if !ok {
			return nil, fmt.Errorf("incomplete capture data")
		}
	}
	if !closed {
		return nil, fmt.Errorf("incomplete capture close")
	}
	return packets, nil
}

// GoldvecVerifyServerPackets consumes C's length-framed packet sequence through
// the real *server* readOneSegment path. A known session/block is installed so
// server-direction vectors exercise existing-session decrypt, not new-session
// direction policy. No dispatch/event loop or reliability state is involved.
func GoldvecVerifyServerPackets(username, password string, sessionID uint32, wires [][]byte, expectedProtocols []uint8, expectedPayloads [][]byte) error {
	if len(wires) != len(expectedProtocols) || len(wires) != len(expectedPayloads) {
		return fmt.Errorf("wrong packet count")
	}
	blocks, err := cipher.BlockCipherListFromPassword(cipher.HashPassword([]byte(password), []byte(username)), true)
	if err != nil {
		return err
	}
	// Pick the live window by authenticating metadata, then the real underlay
	// authenticates every packet again. Generation can straddle key rotation.
	var block cipher.BlockCipher
	for _, candidate := range blocks {
		if _, err := candidate.Decrypt(wires[0][:72]); err == nil {
			block = candidate
			break
		}
	}
	if block == nil {
		return fmt.Errorf("no live window decrypts C metadata")
	}
	a, b, err := goldvecUDPPair()
	if err != nil {
		return err
	}
	defer a.Close()
	defer b.Close()
	u := &PacketUnderlay{baseUnderlay: *newBaseUnderlay(false, 1500, nil), conn: b}
	s := NewSession(sessionID, false, 1500, nil, nil)
	s.remoteAddr = a.LocalAddr()
	s.block.Store(&block)
	u.sessionMap.Store(sessionID, s)
	for i, wire := range wires {
		if len(wire) < 72 || len(wire) > 1500 {
			return fmt.Errorf("invalid C packet length %d", len(wire))
		}
		// The read path resets read deadlines internally. A watchdog closes the
		// socket on malformed/drop input instead of hanging for its production timeout.
		timer := time.AfterFunc(5*time.Second, func() { b.Close() })
		if _, err := a.WriteTo(wire, b.LocalAddr()); err != nil {
			timer.Stop()
			return err
		}
		seg, addr, err := u.readOneSegment()
		timer.Stop()
		if err != nil || seg == nil || addr == nil {
			return fmt.Errorf("C packet %d read: %v", i, err)
		}
		if uint8(seg.metadata.Protocol()) != expectedProtocols[i] || !bytes.Equal(seg.payload, expectedPayloads[i]) || seg.transport != common.PacketTransport {
			return fmt.Errorf("C packet %d protocol/payload mismatch", i)
		}
		id, err := seg.SessionID()
		if err != nil || id != sessionID {
			return fmt.Errorf("C packet %d session mismatch", i)
		}
		if ss, ok := toSessionStruct(seg.metadata); ok {
			if ss.seq != uint32(i) || ss.statusCode != 0 || int(ss.payloadLen) != len(expectedPayloads[i]) {
				return fmt.Errorf("C packet %d session fields mismatch", i)
			}
		} else {
			das, _ := toDataAckStruct(seg.metadata)
			if das.seq != uint32(i) || das.unAckSeq != 17 || das.windowSize != 4096 || das.fragment != 0 || das.lowEntropyMode != 0 || int(das.payloadLen) != len(expectedPayloads[i]) {
				return fmt.Errorf("C packet %d data fields mismatch", i)
			}
		}
	}
	return nil
}
