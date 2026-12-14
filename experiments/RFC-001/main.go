package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func command(input []byte, name string, args ...string) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		panic(fmt.Sprintf("%s %s failed: %v", name, args[0], err))
	}
	return out
}

func provision(dir string) string {
	check(os.Mkdir(dir, 0700))
	for _, alg := range []string{"ES512", "ECMR"} {
		path := dir + "/" + alg + ".jwk"
		command(nil, "jose", "jwk", "gen", "-i", `{"alg":"`+alg+`"}`, "-o", path)
		check(os.Chmod(path, 0400))
	}
	check(os.Chmod(dir, 0500))
	return strings.TrimSpace(string(command(nil, "jose", "jwk", "thp", "-i", dir+"/ES512.jwk", "-a", "S256")))
}

// Capture only the synthetic Clevis exchange in memory, to replay identical
// workloads without timing the client-side shell scripts or logging bodies.
func roundTrip(w *worker, thumb string, id int) exchange {
	base := fmt.Sprintf("/d/%d", id)
	rec := regexp.MustCompile(`^/rec/[A-Za-z0-9_-]+$`)
	captured := make(chan exchange, 1)
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		path, ok := strings.CutPrefix(r.RequestURI, base)
		isRec := r.Method == "POST" && rec.MatchString(path)
		if !ok || !(isRec || r.Method == "GET" && path == "/adv/"+thumb) {
			rw.WriteHeader(404)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, 4096))
		check(err)
		x := request(r.Method, path, r.Header.Get("Content-Type"), body)
		status, ct, out, err := w.call(r.Context(), x)
		check(err)
		if isRec && status == 200 {
			x.want = out
			captured <- x
		}
		rw.Header().Set("Content-Type", ct)
		rw.WriteHeader(status)
		_, err = rw.Write(out)
		check(err)
	}))
	defer server.Close()
	plain := []byte("RFC-001 disposable fixture")
	cfg := fmt.Sprintf(`{"url":"%s%s","thp":"%s"}`, server.URL, base, thumb)
	cipher := command(plain, "clevis", "encrypt", "tang", cfg)
	if !bytes.Equal(plain, command(cipher, "clevis", "decrypt")) {
		panic("Clevis plaintext mismatch")
	}
	select {
	case x := <-captured:
		return x
	default:
		panic("missing recovery")
	}
}

func main() {
	if os.Geteuid() == 0 {
		panic("run unprivileged")
	}
	root, err := os.MkdirTemp("", "rfc001-")
	check(err)
	defer os.RemoveAll(root)
	var dirs, thumbs []string
	for i := range 100 {
		dir := fmt.Sprintf("%s/%d", root, i)
		dirs = append(dirs, dir)
		thumbs = append(thumbs, provision(dir))
		defer os.Chmod(dir, 0700)
	}
	if thumbs[0] == thumbs[1] {
		panic("identical signing keys")
	}
	checkStorage(root)
	checkAdmission(root, start(dirs[0], 0))
	var requests [2]exchange
	for _, mode := range []string{"exec", "listen"} {
		workers := make([]*worker, 0, 100)
		for i, dir := range dirs {
			port := 0
			if mode == "listen" {
				port = 18000 + i
			}
			workers = append(workers, start(dir, port))
			if i == 1 || i == 9 || i == 99 {
				idle(mode, len(workers), port != 0)
			}
			if i != 1 {
				continue
			}
			for j, w := range workers {
				begin := time.Now()
				w.expect(advertisement, 200)
				fmt.Printf("%s first_adv_ms=%.2f\n", mode, ms(time.Since(begin)))
				x := roundTrip(w, thumbs[j], j)
				workers[1-j].expect(exchange{wire: x.wire}, 404)
				if mode == "exec" {
					requests[j] = x
				}
				w.expect(requests[j], 200)
			}
			fmt.Println(mode, "Clevis and cross-key checks passed")
			for _, load := range []int{1, 10, 50, 100} {
				measure(mode, "adv", workers, [2]exchange{advertisement, advertisement}, load)
				measure(mode, "rec", workers, requests, load)
			}
		}
		shutdown(mode, workers, requests[1])
	}
	fmt.Println("PASS")
}
