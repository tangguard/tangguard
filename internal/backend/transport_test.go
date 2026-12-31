package backend

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// RFC 6455 section 1.3 example challenge and corresponding accept value.
var request = "GET / HTTP/1.1\r\nHost: server.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
	"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: tangguard.v1\r\nSec-WebSocket-Key: " +
	base64.StdEncoding.EncodeToString([]byte("the sample nonce")) + "\r\n\r\n"

// Use an independent wire peer so neither side of the assertions relies
// on Coder's client, automatic Pong handling or close code translation.
type wire struct {
	c  net.Conn
	br *bufio.Reader
}

func running(t *testing.T, customize func(*protocol)) (fixture, *tls.Config, context.CancelFunc) {
	t.Helper()
	x := setup(t)
	client, _ := x.enroll(t, "pair")
	if customize != nil {
		customize(&x.l.protocol)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- x.l.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("listener did not drain")
		}
	})
	return x, client, cancel
}

func (x fixture) connect(t *testing.T, client *tls.Config) wire {
	t.Helper()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: handshakeTimeout}, "tcp", x.l.listener.Addr().String(), client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return wire{c, bufio.NewReader(c)}
}

func (w wire) upgrade(t *testing.T, raw string, want int) wire {
	t.Helper()
	if _, err := io.WriteString(w.c, raw); err != nil {
		t.Fatal(err)
	}
	r, err := http.ReadResponse(w.br, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != want {
		t.Fatalf("HTTP %d, want %d", r.StatusCode, want)
	}
	if want == 101 && (r.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" ||
		r.Header.Get("Sec-WebSocket-Protocol") != subprotocol || r.Header.Values("Sec-WebSocket-Extensions") != nil) {
		t.Fatal("invalid handshake")
	}
	return w
}

func (w wire) send(t *testing.T, op byte, p []byte) {
	t.Helper()
	b := []byte{op}
	if len(p) < 126 {
		b = append(b, 128|byte(len(p)))
	} else {
		b = append(b, 128|126)
		b = binary.BigEndian.AppendUint16(b, uint16(len(p)))
	}
	mask := []byte{3, 5, 7, 9}
	b = append(b, mask...)
	for i, v := range p {
		b = append(b, v^mask[i%4])
	}
	if _, err := w.c.Write(b); err != nil {
		t.Fatal(err)
	}
}

func (w wire) receive(t *testing.T, op byte) []byte {
	t.Helper()
	var h [2]byte
	if _, err := io.ReadFull(w.br, h[:]); err != nil {
		t.Fatal(err)
	}
	if h[0] != op || h[1] > 126 {
		t.Fatalf("unexpected frame %x", h)
	}
	size := uint16(h[1])
	if size == 126 {
		if err := binary.Read(w.br, binary.BigEndian, &size); err != nil {
			t.Fatal(err)
		}
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(w.br, b); err != nil {
		t.Fatal(err)
	}
	return b
}

func (w wire) closed(t *testing.T, code uint16) {
	t.Helper()
	b := w.receive(t, 0x88)
	if len(b) != 2 || binary.BigEndian.Uint16(b) != code {
		t.Fatalf("close %x want %d", b, code)
	}
	w.send(t, 0x88, b)
}

func TestUpgradeAndOwnership(t *testing.T) {
	x, c, cancel := running(t, nil)
	for _, bad := range []string{"POST /", "GET /?", "GET //", "GET /path"} {
		x.connect(t, c).upgrade(t, strings.Replace(request, "GET /", bad, 1), 400)
	}
	for _, bad := range []string{"Cookie: x", "Authorization: Bearer x", "Sec-WebSocket-Extensions: permessage-deflate", "Sec-WebSocket-Extensions:", "Sec-WebSocket-Protocol: tangguard.v1", "Content-Length: 1", "X-Fill: " + strings.Repeat("x", 8192)} {
		x.connect(t, c).upgrade(t, badHeader(bad), 400)
	}
	for from, to := range map[string]string{"HTTP/1.1": "HTTP/1.0", "server.example": "other.example", subprotocol: "TangGuard.v1", "13": "12", "dGhl": "!"} {
		x.connect(t, c).upgrade(t, strings.Replace(request, from, to, 1), 400)
	}
	w := x.connect(t, c).upgrade(t, request, 101)
	x.connect(t, c).upgrade(t, request, 409)
	w.send(t, 0x89, []byte("incumbent"))
	if string(w.receive(t, 0x8a)) != "incumbent" {
		t.Fatal("incumbent displaced")
	}
	cancel()
	w.closed(t, 1000)
}

func badHeader(h string) string { return strings.TrimSuffix(request, "\r\n") + h + "\r\n\r\n" }

func TestPendingUpgradeRevoked(t *testing.T) {
	x, c, _ := running(t, nil)
	w := x.connect(t, c)
	// A second connection for the same ID can upgrade while the first
	// has not sent HTTP. A completed handshake is not a permanent pin.
	other := x.connect(t, c).upgrade(t, request, 101)
	other.send(t, 0x88, []byte{3, 232})
	other.receive(t, 0x88)
	x.change(t, "revoke")
	if _, err := w.br.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("idle pre-upgrade socket survived revocation", err)
	}
}

func TestReconnectAfterClose(t *testing.T) {
	x, c, _ := running(t, nil)
	w := x.connect(t, c).upgrade(t, request, 101)
	w.send(t, 0x88, []byte{3, 232})
	w.receive(t, 0x88)
	if _, err := w.br.ReadByte(); err != io.EOF {
		t.Fatal("expected closed transport", err)
	}
	// TLS close can precede release by the owning goroutine. A transient
	// duplicate is retryable; never delete the prior reservation here.
	next := x.connect(t, c).upgrade(t, request, 101)
	next.send(t, 0x81, []byte(`{"type":"hello"}`))
	next.failure(t, "invalid_message", 1008)
}

func TestFraming(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   byte
		data []byte
		code uint16
	}{
		{"binary", 0x82, nil, 1003}, {"invalid UTF-8", 0x81, []byte{0xff}, 1007},
		{"maximum", 0x80, make([]byte, 32768), 1008}, {"overflow", 0x80, make([]byte, 32769), 1009},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, c, _ := running(t, nil)
			w := x.connect(t, c).upgrade(t, request, 101)
			if tc.op == 0x80 {
				w.send(t, 1, make([]byte, 32768))
				w.send(t, 0x89, []byte{0, 255})
				if !bytes.Equal(w.receive(t, 0x8a), []byte{0, 255}) {
					t.Fatal("lost interleaved ping")
				}
			}
			w.send(t, tc.op, tc.data)
			if tc.code == 1008 {
				w.failure(t, "invalid_message", 1008)
				return
			}
			w.closed(t, tc.code)
		})
	}
}

func TestHeartbeatAndWriter(t *testing.T) {
	x, c, _ := running(t, func(p *protocol) {
		p.interval = 150 * time.Millisecond
		p.timeout = 350 * time.Millisecond
		p.app = func(ctx context.Context, s *stream) {
			select {
			case data := <-s.in:
				s.send(data.data, nil)
			case <-ctx.Done():
			}
		}
	})
	w := x.connect(t, c).upgrade(t, request, 101)
	w.send(t, 0x81, []byte("text"))
	if string(w.receive(t, 0x81)) != "text" {
		t.Fatal("writer")
	}
	first := w.receive(t, 0x89)
	w.send(t, 0x8a, first)
	next := w.receive(t, 0x89)
	if len(first) == 0 || len(next) == 0 || bytes.Equal(first, next) {
		t.Fatal("ping payload reuse")
	}
	w.send(t, 0x8a, first)
	w.failure(t, "timeout", 1008)
}

func TestQueueLimits(t *testing.T) {
	for _, size := range []int{1, maxMessage} {
		s := newStream()
		b := make([]byte, size)
		for i := 0; i < min(64, maxQueued/size); i++ {
			if !s.send(b, nil) {
				t.Fatal("early overload")
			}
		}
		b[0] = 1
		if s.send(b, nil) || (<-s.end).status != 1013 || (<-s.out).data[0] != 0 {
			t.Fatal("queue boundary or ownership")
		}
	}
}
