// One binary: init marker on the disposable encrypted root, or host lab gate.
package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	if os.Getpid() == 1 {
		if b, err := os.ReadFile("/volume"); err == nil && string(b) == "RFC006\n" {
			fmt.Println("LAB ROOT MOUNTED")
		}
		syscall.Sync()
		check(syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF))
		return
	}
	mode := os.Args[1]
	delay, err := time.ParseDuration(os.Args[2])
	check(err)
	route := regexp.MustCompile(`^/d/fixture/(adv(?:/[A-Za-z0-9_-]+)?|rec/[A-Za-z0-9_-]+|version)$`)
	var mu sync.Mutex
	var first time.Time
	granted := false
	attempt := 0
	gate := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := route.FindStringSubmatch(r.RequestURI)
		if m == nil {
			w.WriteHeader(404)
			return
		}
		path := m[1]
		kind := strings.Split(path, "/")[0]
		if kind == "version" {
			fmt.Println("LAB version 404")
			w.WriteHeader(404)
			return
		}
		if (kind == "rec" && r.Method != "POST") || (kind != "rec" && r.Method != "GET") {
			w.WriteHeader(405)
			return
		}
		if kind == "adv" && strings.Contains(path, "/") {
			kind = "adv/kid"
		}
		if kind == "rec" {
			mu.Lock()
			defer mu.Unlock()
			if first.IsZero() {
				first = time.Now()
			}
			elapsed := time.Since(first)
			fmt.Printf("LAB request rec %.3f\n", elapsed.Seconds())
			if granted {
				w.WriteHeader(403)
				return
			}
			attempt++
			fault := mode
			if mode == "prepare" && attempt <= 3 {
				fault = []string{"403", "503", "drop"}[attempt-1]
				fmt.Println("LAB single", fault)
			}
			if elapsed < delay || fault != mode {
				switch fault {
				case "drop":
					conn, _, err := w.(http.Hijacker).Hijack()
					check(err)
					conn.Close()
					return
				case "hold":
					select {
					case <-time.After(delay - elapsed):
					case <-r.Context().Done():
						return
					}
				default:
					code, err := strconv.Atoi(fault)
					check(err)
					w.WriteHeader(code)
					return
				}
			}
			if time.Since(first) > delay+30*time.Second {
				w.WriteHeader(403)
				return
			}
			granted = true
		} else {
			fmt.Println("LAB request", kind)
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		check(err)
		req, err := http.NewRequest(r.Method, "http://worker/"+path, bytes.NewReader(body))
		check(err)
		req.Header.Set("Content-Type", r.Header.Get("Content-Type"))
		req.Close = true
		var wire bytes.Buffer
		check(req.Write(&wire))
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/libexec/tangd", "keys")
		cmd.Stdin = &wire
		raw, err := cmd.Output()
		check(err)
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
		check(err)
		defer resp.Body.Close()
		fmt.Println("LAB upstream", kind, resp.StatusCode)
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	})
	upstream, err := url.Parse("http://127.0.0.1:19090")
	check(err)
	plain, err := net.Listen("tcp", ":19090")
	check(err)
	secure, err := net.Listen("tcp", ":19443")
	check(err)
	go func() {
		check(http.ServeTLS(secure, httputil.NewSingleHostReverseProxy(upstream), "cert.pem", "key.pem"))
	}()
	fmt.Println("LAB ready")
	check(http.Serve(plain, gate))
}
