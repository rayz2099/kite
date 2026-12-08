package mitm

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeGRPCAndSchemalessProtobuf(t *testing.T) {
	t.Parallel()

	// 构造嵌套 Protobuf: field_1 = 42, field_2 = "hello", field_3 = { field_1 = "nested" }
	nested := []byte{0x0a, 0x06, 'n', 'e', 's', 't', 'e', 'd'}
	var msg []byte
	msg = append(msg, 0x08, 42)
	msg = append(msg, 0x12, 0x05)
	msg = append(msg, []byte("hello")...)
	msg = append(msg, 0x1a, byte(len(nested)))
	msg = append(msg, nested...)

	// 1. 裸 Protobuf 解析
	pbRes := decodeBodyWithFormat(msg, "application/x-protobuf", "", "")
	if pbRes.Format != "protobuf" || pbRes.IsBinary {
		t.Fatalf("unexpected protobuf result: %+v", pbRes)
	}
	var pbDoc map[string]any
	if err := json.Unmarshal([]byte(pbRes.Text), &pbDoc); err != nil {
		t.Fatalf("invalid decoded protobuf JSON: %v\n%s", err, pbRes.Text)
	}
	if pbDoc["field_1"] != float64(42) || pbDoc["field_2"] != "hello" {
		t.Fatalf("unexpected decoded fields: %+v", pbDoc)
	}

	// 2. gRPC 压缩帧（flag=1 gzip）
	var gzMsg bytes.Buffer
	gw := gzip.NewWriter(&gzMsg)
	_, _ = gw.Write(msg)
	_ = gw.Close()
	frame := make([]byte, 5+gzMsg.Len())
	frame[0] = 1
	binary.BigEndian.PutUint32(frame[1:5], uint32(gzMsg.Len()))
	copy(frame[5:], gzMsg.Bytes())

	grpcRes := decodeBodyWithFormat(frame, "application/grpc", "", "gzip")
	if grpcRes.Format != "grpc" || !strings.Contains(grpcRes.Text, `"hello"`) || !strings.Contains(grpcRes.Text, `"nested"`) {
		t.Fatalf("unexpected grpc decode: %+v", grpcRes)
	}

	// 3. gRPC-Web-Text Base64 + Trailer 帧
	var webPayload bytes.Buffer
	webPayload.WriteByte(0)
	_ = binary.Write(&webPayload, binary.BigEndian, uint32(len(msg)))
	webPayload.Write(msg)
	trailerBytes := []byte("grpc-status: 0\r\n")
	webPayload.WriteByte(0x80)
	_ = binary.Write(&webPayload, binary.BigEndian, uint32(len(trailerBytes)))
	webPayload.Write(trailerBytes)

	b64 := base64.StdEncoding.EncodeToString(webPayload.Bytes())
	webRes := decodeBodyWithFormat([]byte(b64), "application/grpc-web-text", "", "")
	if webRes.Format != "grpc" || !strings.Contains(webRes.Text, "grpc-status: 0") {
		t.Fatalf("unexpected grpc-web-text decode: %+v", webRes)
	}
}

func TestDecodeFormImageSSEAndHex(t *testing.T) {
	t.Parallel()

	form := decodeBodyWithFormat([]byte("grant_type=token&scope=read&scope=write"), "application/x-www-form-urlencoded; charset=utf-8", "", "")
	if form.Format != "form" || !strings.Contains(form.Text, `"grant_type": "token"`) {
		t.Fatalf("unexpected form decode: %+v", form)
	}

	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00, 0x00, 0x0d}
	img := decodeBodyWithFormat(pngBytes, "image/png", "", "")
	if img.Format != "image" || !img.IsBinary || img.Base64 == "" || !strings.Contains(img.HexDump, "89 50 4e 47") {
		t.Fatalf("unexpected image decode: %+v", img)
	}

	sse := decodeBodyWithFormat([]byte("data: {\"delta\":\"hi\"}\n\n"), "text/event-stream", "", "")
	if sse.Format != "sse" || !strings.Contains(sse.Text, `"delta"`) {
		t.Fatalf("unexpected sse decode: %+v", sse)
	}

	// 随机非 Protobuf 二进制不可误判成 Protobuf，应降级为 binary + hex dump。
	badProto := []byte{0x0f, 0xff, 0xff, 0xff, 0xff}
	bin := decodeBodyWithFormat(badProto, "application/octet-stream", "", "")
	if bin.Format != "binary" || !bin.IsBinary || !strings.Contains(bin.HexDump, "00000000  0f ff") {
		t.Fatalf("unexpected binary fallback: %+v", bin)
	}
}
