package backend

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
)

const (
	maxMessage   = 65536
	maxQueued    = 256 << 10
	writeTimeout = 5 * time.Second
	pingInterval = 30 * time.Second
	pongTimeout  = 10 * time.Second
)

// Each transport owns one reader and one application writer. Coder
// serializes control frames with data frames, including automatic Pongs.
type stream struct {
	in     chan []byte
	out    chan []byte
	end    chan websocket.StatusCode
	mu     sync.Mutex
	queued int
}

func newStream() *stream {
	return &stream{in: make(chan []byte, 1), out: make(chan []byte, 64), end: make(chan websocket.StatusCode, 1)}
}

func (s *stream) finish(code websocket.StatusCode) {
	select {
	case s.end <- code:
	default:
	}
}

// Producers never wait for the socket. Admission includes an owned copy;
// release its charge when the writer takes the single in-flight message.
func (s *stream) send(p []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(p) > maxMessage || !utf8.Valid(p) {
		s.finish(websocket.StatusInternalError)
		return false
	}
	if len(s.out) == cap(s.out) || len(p) > maxQueued-s.queued {
		s.finish(websocket.StatusTryAgainLater)
		return false
	}
	s.queued += len(p)
	s.out <- bytes.Clone(p)
	return true
}

func (s *stream) write(ctx context.Context, c *websocket.Conn) {
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-s.out:
			s.mu.Lock()
			s.queued -= len(p)
			s.mu.Unlock()
			op, cancel := context.WithTimeout(ctx, writeTimeout)
			err := c.Write(op, websocket.MessageText, p)
			cancel()
			if err != nil {
				s.finish(0)
				return
			}
		}
	}
}

func (s *stream) read(ctx context.Context, c *websocket.Conn) {
	// Bound the assembled payload across fragments. Use our own status-only
	// close for overflow instead of the library's diagnostic reason.
	c.SetReadLimit(maxMessage + 1)
	for {
		kind, r, err := c.Reader(ctx)
		if err != nil {
			s.finish(0)
			return
		}
		if kind != websocket.MessageText {
			s.finish(websocket.StatusUnsupportedData)
			return
		}
		p, err := io.ReadAll(io.LimitReader(r, maxMessage+1))
		if err != nil {
			s.finish(0)
			return
		}
		if len(p) > maxMessage {
			s.finish(websocket.StatusMessageTooBig)
			return
		}
		if !utf8.Valid(p) {
			s.finish(websocket.StatusInvalidFramePayloadData)
			return
		}
		select {
		case s.in <- p:
		default:
			s.finish(websocket.StatusTryAgainLater)
			return
		}
	}
}

func (s *stream) heartbeat(ctx context.Context, c *websocket.Conn, interval, timeout time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			deadline := time.Now().Add(timeout)
			op, cancel := context.WithDeadline(ctx, deadline)
			err := c.Ping(op)
			expired := !time.Now().Before(deadline)
			cancel()
			if err != nil || expired {
				s.finish(websocket.StatusPolicyViolation)
				return
			}
		}
	}
}

// Until the application handshake lands, never acknowledge a greeting
// or grant authority. A transport-only peer can retry after an upgrade.
func unavailable(ctx context.Context, s *stream) {
	select {
	case <-ctx.Done():
	case <-time.After(setupTimeout):
		s.finish(websocket.StatusPolicyViolation)
	case <-s.in:
		s.finish(websocket.StatusTryAgainLater)
	}
}

type protocol struct {
	app               func(context.Context, *stream)
	interval, timeout time.Duration
}

func (p protocol) run(parent context.Context, c *websocket.Conn, raw net.Conn) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	s := newStream()
	wg.Go(func() { s.read(ctx, c) })
	appCtx, stopApp := context.WithCancel(ctx)
	wg.Go(func() { s.write(appCtx, c) })
	wg.Go(func() { s.heartbeat(appCtx, c, p.interval, p.timeout) })
	wg.Go(func() { p.app(appCtx, s) })
	var code websocket.StatusCode
	select {
	case code = <-s.end:
	case <-parent.Done():
		code = websocket.StatusNormalClosure
	}
	stopApp()
	// Leave the reader available for the closing handshake. Bound even
	// a peer that stops reading or never acknowledges Close.
	force := time.AfterFunc(time.Second, func() { raw.Close() })
	if code != 0 {
		c.Close(code, "")
	}
	cancel()
	raw.Close()
	force.Stop()
	wg.Wait()
}
