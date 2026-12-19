// Package worker runs one already-admitted Tang exchange. It has no listener,
// queue, authorization state, configurable executable or unconfined fallback.
package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	launcher           = "/usr/libexec/tangguard-worker"
	timeout            = 5 * time.Second
	headerLimit        = 8 << 10
	RecoveryLimit      = 16 << 10
	advertisementLimit = 256 << 10
	diagnosticLimit    = 4 << 10
	JWK                = "application/jwk+json"
	jose               = "application/jose+json"
)

var (
	ErrRequest = errors.New("invalid_worker_request")
	ErrWorker  = errors.New("worker_failed")
	ErrSandbox = errors.New("worker_confinement_failed")
	adv        = regexp.MustCompile(`^/adv(/[a-zA-Z0-9_-]{1,128})?$`)
	rec        = regexp.MustCompile(`^/rec/[a-zA-Z0-9_-]{1,128}$`)
)

// Path is the raw device-relative path after routing. No client headers other
// than the checked media type are represented here.
type Request struct {
	Method, Path, ContentType string
	Body                      []byte
}

type Response struct {
	Status      int
	ContentType string
	Body        []byte
}

// ValidObject checks the bounded Tang JSON envelope, not the key semantics.
func ValidObject(b []byte) bool {
	return utf8.Valid(b) && json.Valid(b) && bytes.TrimSpace(b)[0] == '{'
}

// ValidRoute checks the unmodified suffix after the device prefix.
func (r Request) ValidRoute() bool {
	return r.Method == "GET" && adv.MatchString(r.Path) || r.Method == "POST" && rec.MatchString(r.Path)
}

func (r Request) wire() ([]byte, int, error) {
	if !r.ValidRoute() {
		return nil, 0, ErrRequest
	}
	switch {
	case r.Method == "GET" && len(r.Body) == 0 && r.ContentType == "":
		return []byte("GET " + r.Path + " HTTP/1.1\r\nHost: worker\r\nConnection: close\r\n\r\n"), advertisementLimit, nil
	case r.Method == "POST" && r.ContentType == JWK && len(r.Body) <= RecoveryLimit && ValidObject(r.Body):
		h := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: worker\r\nConnection: close\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", r.Path, JWK, len(r.Body))
		return append([]byte(h), r.Body...), RecoveryLimit, nil
	default:
		return nil, 0, ErrRequest
	}
}

// Parse only the exact framing emitted by the admitted Tang version. In
// particular, never accept redirects, extra headers, chunking or a second reply.
func parse(raw []byte, limit int) (Response, error) {
	head, body, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok || len(head)+4 > headerLimit || len(body) > limit {
		return Response{}, ErrWorker
	}
	if len(body) == 0 {
		switch string(head) {
		case "HTTP/1.1 400 Bad Request\r\nContent-Length: 0":
			return Response{Status: 400}, nil
		case "HTTP/1.1 403 Forbidden\r\nContent-Length: 0":
			return Response{Status: 403}, nil
		case "HTTP/1.1 404 Not Found\r\nContent-Length: 0":
			return Response{Status: 404}, nil
		default:
			return Response{}, ErrWorker
		}
	}
	media := JWK
	if limit == advertisementLimit {
		media = jose
	}
	want := "HTTP/1.1 200 OK\r\nContent-Type: " + media + "\r\nContent-Length: " + strconv.Itoa(len(body))
	if string(head) != want || !ValidObject(body) {
		return Response{}, ErrWorker
	}
	return Response{Status: 200, ContentType: media, Body: body}, nil
}

// Each pipe has its own writer. Overflow cancels even a child that continues
// running after its pipe closes. Never retain or propagate diagnostics.
type capped struct {
	remaining int
	cancel    context.CancelFunc
	// A nil buffer discards diagnostics. For stdout, switch from the header
	// budget to the independent body budget at the first CRLF CRLF.
	out       *bytes.Buffer
	bodyLimit int
}

func (w *capped) Write(p []byte) (int, error) {
	n := len(p)
	if w.bodyLimit != 0 {
		for len(p) > 0 && w.remaining > 0 {
			w.out.WriteByte(p[0])
			p = p[1:]
			w.remaining--
			if bytes.HasSuffix(w.out.Bytes(), []byte("\r\n\r\n")) {
				w.remaining, w.bodyLimit = w.bodyLimit, 0
				break
			}
		}
	}
	if len(p) > w.remaining || (w.bodyLimit != 0 && w.remaining == 0) {
		w.cancel()
		return 0, ErrWorker
	}
	w.remaining -= len(p)
	if w.out != nil {
		w.out.Write(p)
	}
	return n, nil
}

// Prepared owns the normalized bytes. Validate before reserving or debiting.
type Prepared struct {
	data  []byte
	limit int
	key   string
}

func (r Request) Prepare() (Prepared, error) {
	data, limit, err := r.wire()
	if err != nil {
		return Prepared{}, err
	}
	p := Prepared{data: data, limit: limit}
	if r.Method == "POST" {
		p.key = r.Path[len("/rec/"):]
	}
	return p, nil
}

func (p Prepared) Advertisement() bool { return p.limit == advertisementLimit }

// ExchangeKey is the exact validated POST suffix, empty for advertisements.
func (p Prepared) ExchangeKey() string { return p.key }

// Run borrows a verified generation descriptor until the child is reaped.
// The caller owns admission, generation lifetime and shutdown cancellation.
func (p Prepared) Run(ctx context.Context, generation *os.File) (Response, error) {
	if p.data == nil {
		return Response{}, ErrRequest
	}
	if generation == nil {
		return Response{}, ErrWorker
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher)
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{generation}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return exchange(ctx, cmd, p.data, p.limit)
}

func exchange(ctx context.Context, cmd *exec.Cmd, data []byte, limit int) (Response, error) {
	var out bytes.Buffer
	stop := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stdout = &capped{remaining: headerLimit, bodyLimit: limit, out: &out, cancel: stop}
	cmd.Stderr = &capped{remaining: diagnosticLimit, cancel: stop}
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		return Response{}, ctx.Err()
	}
	if err != nil {
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 125 {
			return Response{}, ErrSandbox
		}
		return Response{}, ErrWorker
	}
	return parse(out.Bytes(), limit)
}
