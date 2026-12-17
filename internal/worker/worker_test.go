package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestNormalizedRequest(t *testing.T) {
	body := []byte("{\"kty\":\"EC\"}\n")
	data, limit, err := (Request{"POST", "/rec/a_9-b", jwk, body}).wire()
	if err != nil || limit != recoveryLimit || !bytes.Equal(data, append([]byte("POST /rec/a_9-b HTTP/1.1\r\nHost: worker\r\nConnection: close\r\nContent-Type: application/jwk+json\r\nContent-Length: 13\r\n\r\n"), body...)) {
		t.Fatal("request normalization")
	}
	for _, path := range []string{"/adv", "/adv/" + strings.Repeat("x", 128)} {
		if _, n, err := (Request{Method: "GET", Path: path}).wire(); err != nil || n != advertisementLimit {
			t.Fatal(path)
		}
	}
	for _, r := range []Request{
		{"GET", "/adv/", "", nil}, {"GET", "//adv", "", nil}, {"GET", "/adv/../../x", "", nil},
		{"GET", "/adv/" + strings.Repeat("x", 129), "", nil}, {"GET", "/adv?x", "", nil},
		{"GET", "/adv", "", body}, {"GET", "/adv\r\nX: bad", "", nil},
		{"POST", "/rec/x", "application/json", body}, {"POST", "/rec/x", jwk + "\r\nX: bad", body},
		{"POST", "/rec/x%2fy", jwk, body}, {"POST", "/rec/x", jwk, []byte("{}{}")},
		{"POST", "/rec/x", jwk, append(body, bytes.Repeat([]byte(" "), recoveryLimit)...)},
	} {
		if _, err := Run(t.Context(), nil, r); err != ErrRequest {
			t.Fatal("accepted invalid request", r.Path, err)
		}
	}
}

const good = "HTTP/1.1 200 OK\r\nContent-Type: application/jwk+json\r\nContent-Length: 2\r\n\r\n{}"

func TestStreamingLimits(t *testing.T) {
	for _, header := range []string{"x\r\n\r\n", strings.Repeat("x", headerLimit-4) + "\r\n\r\n"} {
		var out bytes.Buffer
		stopped := false
		w := capped{remaining: headerLimit, bodyLimit: 2, out: &out, cancel: func() { stopped = true }}
		for _, chunk := range []string{header[:len(header)-2], "\r", "\n{}"} {
			if n, err := io.WriteString(&w, chunk); err != nil || n != len(chunk) {
				t.Fatal(n, err)
			}
		}
		if _, err := io.WriteString(&w, "x"); err != ErrWorker || !stopped || out.String() != header+"{}" {
			t.Fatal("body overflow")
		}
	}
}

func TestStrictFraming(t *testing.T) {
	for _, status := range []string{"400 Bad Request", "403 Forbidden", "404 Not Found"} {
		r, err := parse([]byte("HTTP/1.1 "+status+"\r\nContent-Length: 0\r\n\r\n"), recoveryLimit)
		if err != nil || fmt.Sprint(r.Status) != status[:3] {
			t.Fatal(status)
		}
	}
	for _, bad := range []string{
		good + good, good + "\n", strings.ReplaceAll(good, "\r\n", "\n"),
		strings.Replace(good, "200 OK", "302 Found", 1),
		strings.Replace(good, "2\r\n", "2\r\nContent-Length: 2\r\n", 1),
		strings.Replace(good, "2\r\n", "2\r\nTransfer-Encoding: chunked\r\n", 1),
		strings.Replace(good, "2\r\n", "02\r\n", 1), strings.Replace(good, "2\r\n", "3\r\n", 1),
		strings.Replace(good, jwk, jose, 1), strings.Replace(good, "{}", "[]", 1),
		"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
		strings.Repeat("x", headerLimit) + good,
	} {
		if _, err := parse([]byte(bad), recoveryLimit); err != ErrWorker {
			t.Fatal("accepted malformed response")
		}
	}
}

// Use the test executable to exercise real pipes, EOF, cancellation and reaping.
func TestChild(t *testing.T) {
	mode := os.Getenv("TG_WORKER_TEST_CHILD")
	if mode == "" {
		return
	}
	if mode == "stall" {
		time.Sleep(time.Minute)
		os.Exit(1)
	}
	b, err := io.ReadAll(os.Stdin)
	if err != nil || string(b) != "one request" {
		os.Exit(2)
	}
	switch mode {
	case "setup":
		os.Exit(125)
	case "noisy":
		_, _ = os.Stderr.Write(bytes.Repeat([]byte("x"), diagnosticLimit+1))
		time.Sleep(time.Minute)
	case "flood":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("x"), headerLimit+recoveryLimit+1))
		time.Sleep(time.Minute)
	}
	fmt.Fprint(os.Stderr, "private diagnostic")
	fmt.Print(good)
	if mode == "failed" {
		os.Exit(1)
	}
	os.Exit(0)
}

func TestSupervision(t *testing.T) {
	for mode, want := range map[string]error{"ok": nil, "failed": ErrWorker, "setup": ErrSandbox, "noisy": ErrWorker, "flood": ErrWorker, "stall": context.DeadlineExceeded} {
		t.Run(mode, func(t *testing.T) {
			wait := 4 * time.Second
			input := []byte("one request")
			if mode == "stall" {
				wait = 200 * time.Millisecond
				input = make([]byte, 1<<20)
			}
			ctx, cancel := context.WithTimeout(t.Context(), wait)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestChild$")
			cmd.Env = []string{"TG_WORKER_TEST_CHILD=" + mode, "GORACE=atexit_sleep_ms=0"}
			r, err := exchange(ctx, cmd, input, recoveryLimit)
			if !errors.Is(err, want) || cmd.ProcessState == nil {
				t.Fatal("unexpected result or unreaped child", err)
			}
			if want == nil {
				if r.Status != 200 || r.ContentType != jwk || string(r.Body) != "{}" {
					t.Fatal("bad response")
				}
			} else if r.Status != 0 || len(r.Body) != 0 {
				t.Fatal("leaked failed response")
			}
		})
	}
}
