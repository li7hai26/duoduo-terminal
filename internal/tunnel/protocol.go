package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	HeaderSize = 9

	FrameOpen    uint8 = 1 // JSON payload {"network":"tcp","address":"host:port"}
	FrameOpenOK  uint8 = 2
	FrameOpenErr uint8 = 3 // UTF-8 error string
	FrameData    uint8 = 4 // raw stream bytes
	FrameClose   uint8 = 5
	FramePing    uint8 = 6 // 8-byte UnixNano timestamp
	FramePong    uint8 = 7 // echoes timestamp
	FrameMeta    uint8 = 8 // JSON payload AgentMeta
)

var (
	ErrFrameTooShort = errors.New("tunnel: frame too short")
	ErrFrameLength   = errors.New("tunnel: frame payload length mismatch")
)

// Frame represents a single multiplexed binary frame over WebSocket.
// Wire format: [Type: 1B][StreamID: 4B BE][Length: 4B BE][Payload: Length B]
type Frame struct {
	Type     uint8
	StreamID uint32
	Payload  []byte
}

// OpenRequest is the JSON payload for FrameOpen.
type OpenRequest struct {
	Network string `json:"network"`
	Address string `json:"address"`
}

// AgentMeta is the JSON payload for FrameMeta.
type AgentMeta struct {
	Version  string `json:"version"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
}

// EncodeFrame encodes a Frame into its wire binary format.
func EncodeFrame(f Frame) []byte {
	buf := make([]byte, HeaderSize+len(f.Payload))
	buf[0] = f.Type
	binary.BigEndian.PutUint32(buf[1:5], f.StreamID)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(f.Payload)))
	if len(f.Payload) > 0 {
		copy(buf[HeaderSize:], f.Payload)
	}
	return buf
}

// DecodeFrame decodes a binary wire message into a Frame.
func DecodeFrame(b []byte) (Frame, error) {
	if len(b) < HeaderSize {
		return Frame{}, fmt.Errorf("%w: got %d bytes, need at least %d", ErrFrameTooShort, len(b), HeaderSize)
	}
	frameType := b[0]
	streamID := binary.BigEndian.Uint32(b[1:5])
	length := binary.BigEndian.Uint32(b[5:9])
	if len(b) != HeaderSize+int(length) {
		return Frame{}, fmt.Errorf("%w: header length=%d, actual payload=%d", ErrFrameLength, length, len(b)-HeaderSize)
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		copy(payload, b[HeaderSize:])
	}
	return Frame{
		Type:     frameType,
		StreamID: streamID,
		Payload:  payload,
	}, nil
}
