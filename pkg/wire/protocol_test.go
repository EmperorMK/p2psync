package wire

import (
	"bufio"
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w := bufio.NewWriter(&buf)
	body, _ := Encode(TypeHello, 0, Hello{NodeID: "abc", ProtoVer: 1})
	w.Write(body)
	w.Flush()
	fr, err := ReadFrame(bufio.NewReader(&buf), MaxControlFrame)
	if err != nil {
		t.Fatal(err)
	}
	if fr.Type != TypeHello {
		t.Fatalf("type %d", fr.Type)
	}
	var h Hello
	if err := DecodeJSON(fr, &h); err != nil {
		t.Fatal(err)
	}
	if h.NodeID != "abc" || h.ProtoVer != 1 {
		t.Fatalf("%+v", h)
	}
}

func TestOversizeFrameRejected(t *testing.T) {
	var buf bytes.Buffer
	huge := make([]byte, MaxControlFrame+16)
	WriteFrame(&buf, TypeIndex, 0, huge[:100]) // small real frame is fine
	// manually write an oversized length header
	buf.Reset()
	buf.Write([]byte{0xff, 0xff, 0xff, 0xff, 0, 2, 0, 0})
	_, err := ReadFrame(bufio.NewReader(&buf), MaxControlFrame)
	if err == nil {
		t.Fatal("oversize accepted")
	}
}
