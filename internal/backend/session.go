package backend

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/coder/websocket"
	v1 "github.com/tangguard/tangguard/internal/protocol"
	"github.com/tangguard/tangguard/internal/storage"
)

const readyTimeout = 30 * time.Second

// Both identities come from the pinned installation and mTLS registration.
// Neither the HTTP request nor a greeting can supply them.
type peer struct {
	lifetime              context.Context
	owner                 *storage.BackendSession
	installation, backend string
	expires               time.Time
	check                 func() error
}

func (s *stream) authorized() bool {
	err := s.peer.check()
	if err == nil {
		return true
	}
	if err == storage.ErrUncertain {
		s.fail(v1.Internal)
	} else {
		s.fail(v1.AccessLost)
	}
	return false
}

func (s *stream) receive(ctx context.Context, expected string, after, deadline time.Time) (time.Time, bool) {
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-ctx.Done():
	case <-timeout:
		s.fail(v1.Timeout)
	case msg := <-s.in:
		code, silent := v1.Client(msg.data, expected)
		switch {
		case ctx.Err() != nil:
		case silent:
			s.finish(websocket.StatusCode(code.Status()))
		case !deadline.IsZero() && !time.Now().Before(deadline):
			s.fail(v1.Timeout)
		case !s.authorized():
			return time.Time{}, false
		case code != "":
			s.fail(code)
		case msg.started.Before(after):
			s.fail(v1.Unexpected)
		default:
			return msg.completed, true
		}
	}
	return time.Time{}, false
}

func establish(ctx context.Context, s *stream) {
	hello, ok := s.receive(ctx, "hello", s.start, s.start.Add(setupTimeout))
	if !ok {
		return
	}
	// A single budget includes generating and writing welcome. Do not
	// advance to ready on enqueue: the reader keeps servicing controls.
	deadline := hello.Add(readyTimeout)
	var id [16]byte
	rand.Read(id[:])
	welcome := v1.Welcome{
		Type: "welcome", Version: 1, Installation: s.peer.installation, Backend: s.peer.backend,
		Session: base64.RawURLEncoding.EncodeToString(id[:]), Capabilities: []string{},
	}
	data, err := json.Marshal(welcome)
	if err != nil {
		s.fail(v1.Internal)
		return
	}
	written := make(chan time.Time, 1)
	if !s.send(data, written) {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(time.Until(deadline)):
		s.fail(v1.Timeout)
		return
	case sent := <-written:
		if _, ok := s.receive(ctx, "ready", sent, deadline); !ok {
			return
		}
	}
	// Active with an empty selection. Only a terminal peer error is
	// meaningful until a server-initiated maintenance exchange exists.
	s.peer.owner.Ready()
	s.receive(ctx, "", time.Time{}, time.Time{})
}
