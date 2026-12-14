// Linux-only disposable experiment. Not a public HTTP server.
package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

const (
	tangd   = "/usr/libexec/tangd"
	timeout = 5 * time.Second
)

type worker struct {
	dir, addr string
	listener  *exec.Cmd
}

func start(dir string, port int) *worker {
	w := &worker{dir: dir}
	if port == 0 {
		return w
	}
	w.addr = "127.0.0.1:" + strconv.Itoa(port)
	w.listener = exec.Command(tangd, "-l", "-p", strconv.Itoa(port), dir)
	w.listener.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	check(w.listener.Start())
	deadline := time.Now().Add(timeout)
	for {
		c, err := net.DialTimeout("tcp", w.addr, time.Second)
		if err == nil {
			c.Close()
			return w
		}
		if time.Now().After(deadline) {
			panic("listener startup timeout")
		}
		time.Sleep(time.Millisecond)
	}
}

func (w *worker) stop() {
	if w.listener != nil {
		check(syscall.Kill(-w.listener.Process.Pid, syscall.SIGTERM))
		err := w.listener.Wait()
		if err == nil || w.listener.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
			panic("unexpected listener exit")
		}
	}
}

type exchange struct {
	wire []byte
	want []byte // deterministic response for the same synthetic recovery request
}

func request(method, path, contentType string, body []byte) exchange {
	r, err := http.NewRequest(method, "http://worker"+path, bytes.NewReader(body))
	check(err)
	r.Close = true
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	var b bytes.Buffer
	check(r.Write(&b))
	return exchange{wire: b.Bytes()}
}

var advertisement = request("GET", "/adv", "", nil)

type limitedOutput struct{ buf bytes.Buffer }

func (o *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > 65536-o.buf.Len() {
		return 0, fmt.Errorf("response too large")
	}
	return o.buf.Write(p)
}

// Both models receive identical HTTP/1.1 bytes and EOF. Do not retry.
func (w *worker) call(ctx context.Context, x exchange) (int, string, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var raw []byte
	if w.listener == nil {
		cmd := exec.CommandContext(ctx, tangd, w.dir)
		cmd.Stdin = bytes.NewReader(x.wire)
		var out limitedOutput
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil {
			return 0, "", nil, err
		}
		raw = out.buf.Bytes()
	} else {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", w.addr)
		if err != nil {
			return 0, "", nil, err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		if _, err = conn.Write(x.wire); err != nil {
			return 0, "", nil, err
		}
		if err = conn.(*net.TCPConn).CloseWrite(); err != nil {
			return 0, "", nil, err
		}
		raw, err = io.ReadAll(io.LimitReader(conn, 65537))
		if err != nil {
			return 0, "", nil, err
		}
	}
	if len(raw) > 65536 {
		return 0, "", nil, fmt.Errorf("response too large")
	}
	reader := bufio.NewReader(bytes.NewReader(raw))
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Content-Type"), body, err
}

func (w *worker) expect(x exchange, status int) []byte {
	code, _, body, err := w.call(context.Background(), x)
	check(err)
	if code != status || (x.want != nil && !bytes.Equal(x.want, body)) {
		panic(fmt.Sprintf("unexpected response: HTTP %d (expected %d) or body mismatch", code, status))
	}
	return body
}
