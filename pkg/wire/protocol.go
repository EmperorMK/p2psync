// Package wire defines the p2psync framing and message codec: a
// length-prefixed binary header followed by a JSON payload, with hard caps
// that make a malicious peer unable to exhaust memory with one frame.
package wire

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// ProtocolVersion is bumped on incompatible wire changes.
const ProtocolVersion = 1

// MaxControlFrame bounds control messages; MaxChunkFrame bounds CHUNKs.
const (
	MaxControlFrame = 1 << 20 // 1 MiB
	MaxChunkFrame   = 2 << 20 // 2 MiB
)

// Message types.
const (
	TypeHello uint16 = 1
	TypeIndex uint16 = 2
	TypeWant  uint16 = 3
	TypeChunk uint16 = 4
	TypeAck   uint16 = 5
	TypePlan  uint16 = 6
	TypeError uint16 = 7
	TypeBye   uint16 = 8
)

// Hello opens a session.
type Hello struct {
	NodeID    string `json:"node_id"`
	Name      string `json:"name"`
	ProtoVer  int    `json:"proto_ver"`
	RootID    string `json:"root_id"`
}

// Want requests named blocks.
type Want struct {
	Hashes []string `json:"hashes"`
}

// Chunk carries one block. Data must hash to Hash; receivers verify.
type Chunk struct {
	Hash     string `json:"hash"`
	Data     []byte `json:"data"`
	Checksum string `json:"checksum"` // redundant integrity field: hash of Data
}

// Error is terminal for the session.
type Error struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
}

// Frame is the decoded envelope.
type Frame struct {
	Type   uint16
	Flags  uint16
	Body   []byte
}

// ReadFrame reads one frame, enforcing maxLen on the declared length.
func ReadFrame(r *bufio.Reader, maxLen int) (*Frame, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(hdr[0:4])
	typ := binary.BigEndian.Uint16(hdr[4:6])
	flags := binary.BigEndian.Uint16(hdr[6:8])
	if length > uint32(maxLen) {
		return nil, fmt.Errorf("wire: frame of %d bytes exceeds cap %d", length, maxLen)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return &Frame{Type: typ, Flags: flags, Body: body}, nil
}

// WriteFrame writes one frame.
func WriteFrame(w io.Writer, typ, flags uint16, body []byte) error {
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(len(body)))
	binary.BigEndian.PutUint16(hdr[4:6], typ)
	binary.BigEndian.PutUint16(hdr[6:8], flags)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

// Encode marshals v and wraps it as a frame of the given type.
func Encode(typ, flags uint16, v any) ([]byte, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	// length header + body
	out := make([]byte, 8+len(body))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(body)))
	binary.BigEndian.PutUint16(out[4:6], typ)
	binary.BigEndian.PutUint16(out[6:8], flags)
	copy(out[8:], body)
	return out, nil
}

// DecodeJSON unmarshals a frame body into v.
func DecodeJSON(f *Frame, v any) error {
	return json.Unmarshal(f.Body, v)
}
