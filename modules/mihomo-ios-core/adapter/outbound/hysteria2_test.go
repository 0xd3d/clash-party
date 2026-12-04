package outbound

import (
	"bufio"
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/metacubex/quic-go/quicvarint"

	C "github.com/Dreamacro/clash/constant"
)

func TestHy2StringToBps(t *testing.T) {
	cases := []struct {
		in      string
		want    uint64
		wantErr bool
	}{
		{"", 0, false},
		{"100 mbps", 12500000, false},
		{"200 Mbps", 25000000, false},
		{"100", 12500000, false},
		{"10 MBps", 10000000, false},
		{"1 Gbps", 125000000, false},
		{"500 kbps", 62500, false},
		{"bad-rate", 0, true},
	}

	for _, tc := range cases {
		got, err := hy2StringToBps(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("hy2StringToBps(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
		}
		if got != tc.want {
			t.Fatalf("hy2StringToBps(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestHy2TCPFraming(t *testing.T) {
	req := hy2EncodeTCPRequest("example.com:443", []byte("pad123"))
	r := bufio.NewReader(bytes.NewReader(req))

	frameType, err := quicvarint.Read(r)
	if err != nil || frameType != hy2FrameTypeTCPRequest {
		t.Fatalf("frameType = %x, err = %v", frameType, err)
	}
	addrLen, err := quicvarint.Read(r)
	if err != nil {
		t.Fatalf("addrLen err = %v", err)
	}
	addrBuf := make([]byte, addrLen)
	if _, err := r.Read(addrBuf); err != nil || string(addrBuf) != "example.com:443" {
		t.Fatalf("addr = %q, err = %v", string(addrBuf), err)
	}
	padLen, err := quicvarint.Read(r)
	if err != nil || padLen != 6 {
		t.Fatalf("padLen = %d, err = %v", padLen, err)
	}

	// Valid OK response
	var okResp []byte
	okResp = append(okResp, 0x00)
	okResp = quicvarint.Append(okResp, 0)
	okResp = quicvarint.Append(okResp, 3)
	okResp = append(okResp, 'a', 'b', 'c')
	okResp = append(okResp, []byte("payload")...)

	br := bufio.NewReader(bytes.NewReader(okResp))
	if err := hy2ReadTCPResponse(br); err != nil {
		t.Fatalf("hy2ReadTCPResponse OK failed: %v", err)
	}
	rest := make([]byte, 7)
	if _, err := br.Read(rest); err != nil || string(rest) != "payload" {
		t.Fatalf("remaining payload = %q, err = %v", string(rest), err)
	}

	// Error response
	var errResp []byte
	errResp = append(errResp, 0x01)
	errResp = quicvarint.Append(errResp, uint64(len("dial refused")))
	errResp = append(errResp, []byte("dial refused")...)
	errResp = quicvarint.Append(errResp, 0)

	if err := hy2ReadTCPResponse(bufio.NewReader(bytes.NewReader(errResp))); err == nil || !strings.Contains(err.Error(), "dial refused") {
		t.Fatalf("expected dial refused error, got %v", err)
	}
}

func TestHy2UDPFragmentationRoundTrip(t *testing.T) {
	payload := bytes.Repeat([]byte("H2"), 1500) // 3000 bytes > 1200
	orig := hy2UDPMessage{
		SessionID: 42,
		PacketID:  7,
		FragID:    0,
		FragCount: 1,
		Addr:      "1.1.1.1:53",
		Data:      payload,
	}

	frags := hy2FragmentUDPMessage(orig, hy2MaxDatagramFrameSize)
	if len(frags) < 3 {
		t.Fatalf("expected >= 3 fragments, got %d", len(frags))
	}

	df := newHy2Defragger()
	var assembled hy2UDPMessage
	var done bool
	for i, f := range frags {
		raw := hy2SerializeUDPMessage(f)
		if len(raw) > hy2MaxDatagramFrameSize {
			t.Fatalf("fragment %d size %d exceeds max %d", i, len(raw), hy2MaxDatagramFrameSize)
		}
		parsed, err := hy2ParseUDPMessage(raw)
		if err != nil {
			t.Fatalf("parse fragment %d failed: %v", i, err)
		}
		assembled, done = df.feed(parsed)
		if i < len(frags)-1 && done {
			t.Fatalf("defragger completed early at fragment %d", i)
		}
	}
	if !done {
		t.Fatalf("defragger did not complete after all fragments")
	}
	if assembled.SessionID != 42 || assembled.Addr != "1.1.1.1:53" || !bytes.Equal(assembled.Data, payload) {
		t.Fatalf("reassembled message mismatch")
	}
}

func TestNewHysteria2Config(t *testing.T) {
	hy2, err := NewHysteria2(Hysteria2Option{
		Name:        "KR-Primary-Hy2",
		Server:      "210.126.232.127",
		Port:        443,
		Password:    "test-password",
		SNI:         "www.cloudflare.com",
		Fingerprint: strings.Repeat("a", 64),
		Up:          "100 mbps",
		Down:        "200 mbps",
	})
	if err != nil {
		t.Fatalf("NewHysteria2 failed: %v", err)
	}
	if hy2.Type() != C.Hysteria2 {
		t.Fatalf("Type() = %v, want %v", hy2.Type(), C.Hysteria2)
	}
	if !hy2.SupportUDP() {
		t.Fatalf("expected SupportUDP() == true")
	}
	if hy2.upBps != 12500000 || hy2.downBps != 25000000 {
		t.Fatalf("upBps=%d downBps=%d", hy2.upBps, hy2.downBps)
	}
}

func TestIsHy2RemoteIPv6UnreachableError(t *testing.T) {
	if !isHy2RemoteIPv6UnreachableError(errors.New("hysteria2: remote tcp dial error: dial tcp6 [2606:4700::6812:1192]:443: connect: network is unreachable")) {
		t.Fatalf("expected remote tcp6 network unreachable error to match")
	}
	if !isHy2RemoteIPv6UnreachableError(errors.New("hysteria2: remote tcp dial error: dial tcp6 [2606:4700::1]:443: connect: no route to host")) {
		t.Fatalf("expected remote tcp6 no route to host error to match")
	}
	if isHy2RemoteIPv6UnreachableError(errors.New("hysteria2: remote tcp dial error: dial tcp4 104.18.29.234:443: i/o timeout")) {
		t.Fatalf("expected tcp4 timeout not to match")
	}
	if isHy2RemoteIPv6UnreachableError(nil) {
		t.Fatalf("expected nil not to match")
	}
}
