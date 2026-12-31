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
	v1 "github.com/tangguard/tangguard/internal/protocol"
	"github.com/tangguard/tangguard/internal/storage"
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
	peer   peer
	start  time.Time
	in     chan incoming
	out    chan outgoing
	end    chan termination
	mu     sync.Mutex
	queued int
}

type incoming struct {
	data               []byte
	started, completed time.Time
}

type outgoing struct {
	data    []byte
	written chan time.Time
}

type termination struct {
	status websocket.StatusCode
	report v1.Code
}

func newStream() *stream {
	return &stream{start: time.Now(), in: make(chan incoming, 2), out: make(chan outgoing, 64), end: make(chan termination, 1)}
}

func (s *stream) finish(code websocket.StatusCode) {
	s.stop(termination{status: code})
}

func (s *stream) fail(code v1.Code) {
	s.stop(termination{status: websocket.StatusCode(code.Status()), report: code})
}

func (s *stream) stop(reason termination) {
	select {
	case s.end <- reason:
	default:
	}
}

// Producers never wait for the socket. Admission includes an owned copy;
// release its charge when the writer takes the single in-flight message.
func (s *stream) send(p []byte, written chan time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(p) > maxMessage || !utf8.Valid(p) {
		s.fail(v1.Internal)
		return false
	}
	if len(s.out) == cap(s.out) || len(p) > maxQueued-s.queued {
		s.fail(v1.Overloaded)
		return false
	}
	s.queued += len(p)
	s.out <- outgoing{bytes.Clone(p), written}
	return true
}

func (s *stream) write(ctx context.Context, c *websocket.Conn) {
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-s.out:
			s.mu.Lock()
			s.queued -= len(p.data)
			s.mu.Unlock()
			op, cancel := context.WithTimeout(ctx, writeTimeout)
			err := c.Write(op, websocket.MessageText, p.data)
			at := time.Now()
			cancel()
			if err != nil {
				s.finish(0)
				return
			}
			if p.written != nil {
				p.written <- at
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
		started := time.Now()
		if err != nil {
			s.finish(0)
			return
		}
		if kind != websocket.MessageText {
			s.finish(websocket.StatusUnsupportedData)
			return
		}
		p, err := io.ReadAll(io.LimitReader(r, maxMessage+1))
		completed := time.Now()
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
		case s.in <- incoming{p, started, completed}:
		default:
			s.fail(v1.Overloaded)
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
			if !s.authorized() {
				return
			}
			deadline := time.Now().Add(timeout)
			op, cancel := context.WithDeadline(ctx, deadline)
			err := c.Ping(op)
			expired := !time.Now().Before(deadline)
			cancel()
			if err != nil || expired {
				s.fail(v1.Timeout)
				return
			}
		}
	}
}

type protocol struct {
	app               func(context.Context, *stream)
	interval, timeout time.Duration
}

func (p protocol) run(parent context.Context, c *websocket.Conn, raw net.Conn, identity peer) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	s := newStream()
	s.peer = identity
	wg.Go(func() { s.read(ctx, c) })
	appCtx, stopApp := context.WithCancel(ctx)
	wg.Go(func() { s.write(appCtx, c) })
	wg.Go(func() { s.heartbeat(appCtx, c, p.interval, p.timeout) })
	wg.Go(func() { p.app(appCtx, s) })
	var reason termination
	expiry := time.NewTimer(time.Until(identity.expires))
	defer expiry.Stop()
	select {
	case reason = <-s.end:
	case <-identity.lifetime.Done():
		if context.Cause(identity.lifetime) == storage.ErrUncertain {
			reason = termination{websocket.StatusInternalError, v1.Internal}
		} else {
			reason = termination{websocket.StatusPolicyViolation, v1.AccessLost}
		}
	case <-expiry.C:
		reason = termination{websocket.StatusPolicyViolation, v1.AccessLost}
	case <-parent.Done():
		reason.status = websocket.StatusNormalClosure
	}
	identity.owner.Release()
	stopApp()
	// Leave the reader available for the closing handshake. Bound even
	// a peer that stops reading or never acknowledges Close.
	force := time.AfterFunc(time.Second, func() { raw.Close() })
	if reason.report != "" {
		op, stop := context.WithTimeout(ctx, time.Second)
		_ = c.Write(op, websocket.MessageText, reason.report.Frame())
		stop()
	}
	if reason.status != 0 {
		c.Close(reason.status, "")
	}
	cancel()
	raw.Close()
	force.Stop()
	wg.Wait()
}
