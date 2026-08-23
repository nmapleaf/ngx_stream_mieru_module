//go:build ignore

// This source fragment is copied into a private mieru source tree by
// `make vectors`. The build tag keeps package protocol out of the goldvec
// command's package-main directory; the Makefile removes it from the copy.
package protocol

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/mathext"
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
