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
