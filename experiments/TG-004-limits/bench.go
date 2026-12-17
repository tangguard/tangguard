// Disposable one-shot Tang measurements. Never use installation data.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const launcher = "/build/launcher"
const direct = "/usr/libexec/tangd"
const deadline = 5 * time.Second
const devices = 100

type sample struct {
	Dir        string
	Wire, Want []byte
}

var samples [devices]sample

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func require(ok bool) {
	if !ok {
		panic("fixture assertion failed")
	}
}
func read(path string) string {
	b, e := os.ReadFile(path)
	check(e)
	return strings.TrimSpace(string(b))
}
func command(in []byte, name string, args ...string) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Stdin = bytes.NewReader(in)
	b, e := c.Output()
	check(e)
	return b
}

type bounded struct {
	buf      bytes.Buffer
	limit    int
	cancel   context.CancelFunc
	overflow bool
}

func (b *bounded) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		b.overflow = true
		b.cancel()
		return 0, io.ErrShortWrite
	}
	return b.buf.Write(p)
}

func invoke(binary string, x sample) (string, []byte, time.Duration, int) {
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, x.Dir)
	cmd.Stdin = bytes.NewReader(x.Wire)
	out := bounded{limit: 264 << 10, cancel: cancel}
	diag := bounded{limit: 4096, cancel: cancel}
	cmd.Stdout = &out
	cmd.Stderr = &diag
	check(cmd.Run())
	res, e := http.ReadResponse(bufio.NewReader(&out.buf), nil)
	check(e)
	require(res.StatusCode == 200)
	b, e := io.ReadAll(res.Body)
	check(e)
	check(res.Body.Close())
	require(x.Want == nil || bytes.Equal(x.Want, b))
	return res.Header.Get("Content-Type"), b, cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime(), diag.buf.Len()
}

func prepare() {
	var reqHeader, rec, reply, adv, diag int
	for i := range samples {
		dir := fmt.Sprintf("fixtures/%d", i)
		check(os.Mkdir(dir, 0700))
		for _, alg := range []string{"ES512", "ECMR"} {
			path := dir + "/" + alg + ".jwk"
			command(nil, "jose", "jwk", "gen", "-i", `{"alg":"`+alg+`"}`, "-o", path)
			check(os.Chmod(path, 0400))
		}
		check(os.Chmod(dir, 0500))
		thumb := strings.TrimSpace(string(command(nil, "jose", "jwk", "thp", "-i", dir+"/ES512.jwk", "-a", "S256")))
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
			check(e)
			req, e := http.NewRequest(r.Method, "http://worker"+r.RequestURI, bytes.NewReader(body))
			check(e)
			req.Close = true
			if ct := r.Header.Get("Content-Type"); ct != "" {
				req.Header.Set("Content-Type", ct)
			}
			var wire bytes.Buffer
			check(req.Write(&wire))
			x := sample{Dir: dir, Wire: wire.Bytes()}
			ct, b, _, d := invoke(launcher, x)
			diag = max(diag, d)
			reqHeader = max(reqHeader, wire.Len()-len(body))
			if r.Method == "POST" {
				x.Want = b
				samples[i] = x
				rec = max(rec, len(body))
				reply = max(reply, len(b))
			} else {
				adv = max(adv, len(b))
			}
			w.Header().Set("Content-Type", ct)
			_, e = w.Write(b)
			check(e)
		}))
		plain := []byte("disposable")
		ciphertext := command(plain, "clevis", "encrypt", "tang", fmt.Sprintf(`{"url":"%s","thp":"%s"}`, server.URL, thumb))
		require(bytes.Equal(command(ciphertext, "clevis", "decrypt"), plain))
		server.Close()
		require(len(samples[i].Want) > 0)
	}
	b, e := json.Marshal(samples)
	check(e)
	check(os.WriteFile("fixtures/requests", b, 0600))
	fmt.Printf("Clevis=%d max_header=%d rec_in=%d rec_out=%d adv_out=%d stderr=%d\n", devices, reqHeader, rec, reply, adv, diag)
}

func ms(d time.Duration) float64 { return float64(d) / 1e6 }
func load(binary string, n, repeats int) {
	total := devices * repeats
	elapsed := make([]time.Duration, total)
	cpu := make([]time.Duration, n)
	start := time.Now()
	var wg sync.WaitGroup
	for slot := range n {
		wg.Go(func() {
			for i := slot; i < total; i += n {
				t := time.Now()
				_, _, cost, _ := invoke(binary, samples[i%devices])
				elapsed[i] = time.Since(t)
				cpu[slot] += cost
			}
		})
	}
	wg.Wait()
	wall := time.Since(start)
	slices.Sort(elapsed)
	var cost time.Duration
	for _, v := range cpu {
		cost += v
	}
	fmt.Printf("sandbox=%t slots=%d n=%d p50/95/99/max_ms=%.2f/%.2f/%.2f/%.2f cpu_ms=%.2f ops_s=%.1f\n",
		binary == launcher, n, total, ms(elapsed[total/2-1]), ms(elapsed[total*95/100-1]), ms(elapsed[total*99/100-1]), ms(elapsed[total-1]), ms(cost)/float64(total), float64(total)/wall.Seconds())
}

// Model a synchronized first POST and client-side retries. No server queue.
func burst(spread bool) {
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	tries := make([]int, devices)
	start := time.Now()
	for i, x := range samples {
		wg.Go(func() {
			for {
				tries[i]++
				select {
				case slots <- struct{}{}:
					invoke(launcher, x)
					<-slots
					return
				default:
					delay := time.Second
					if spread {
						delay += time.Duration((i*73+tries[i]*37)%500) * time.Millisecond
					}
					time.Sleep(delay)
				}
			}
		})
	}
	wg.Wait()
	first, rejected := 0, 0
	for _, v := range tries {
		if v == 1 {
			first++
		}
		rejected += v - 1
	}
	fmt.Printf("burst spread=%t first=%d rejected=%d all_ms=%.1f\n", spread, first, rejected, ms(time.Since(start)))
}

// Exercise the capacity policy with real workers stalled before EOF.
func faults() {
	var held []*exec.Cmd
	var active [devices]int
	occupy := func(id int, unattended bool) bool {
		if active[id] >= 2 || len(held) >= 8 || !unattended && len(held) >= 6 {
			return false
		}
		cmd := exec.Command(launcher, samples[id].Dir)
		_, e := cmd.StdinPipe()
		check(e)
		check(cmd.Start())
		held = append(held, cmd)
		active[id]++
		return true
	}
	for i := range 6 {
		require(occupy(i/2, false))
	}
	require(!occupy(3, false) && !occupy(0, true))
	// With the shared pool wedged, a healthy unattended POST must still work.
	invoke(launcher, samples[4])
	for i := range 2 {
		require(occupy(i+3, true))
	}
	require(!occupy(5, true))
	time.Sleep(100 * time.Millisecond)
	for _, cmd := range held {
		require(read(fmt.Sprintf("/proc/%d/comm", cmd.Process.Pid)) == "tangd")
	}
	start := time.Now()
	for _, cmd := range held {
		check(cmd.Process.Kill())
	}
	for _, cmd := range held {
		require(cmd.Wait() != nil && cmd.ProcessState != nil)
	}
	elapsed := time.Since(start)
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher, samples[0].Dir)
	_, e := cmd.StdinPipe()
	check(e)
	start = time.Now()
	require(cmd.Run() != nil && ctx.Err() == context.DeadlineExceeded)
	expired := time.Since(start)
	for _, limit := range []int{4096, 24 << 10, 264 << 10} {
		ctx, stop := context.WithTimeout(context.Background(), deadline)
		out := bounded{limit: limit, cancel: stop}
		noisy := exec.CommandContext(ctx, "/usr/bin/yes")
		noisy.Stdout = &out
		require(noisy.Run() != nil && out.overflow && out.buf.Len() <= limit)
		stop()
	}
	invoke(launcher, samples[0])
	fmt.Printf("reserved=2 per_device=2 kill_reap_8_ms=%.2f deadline_ms=%.2f overflow=pass recovery=pass\n", ms(elapsed), ms(expired))
}

func guest() {
	require(os.Getpid() == 1)
	check(syscall.Mount("devtmpfs", "/dev", "devtmpfs", 0, ""))
	check(syscall.Mount("proc", "/proc", "proc", 0, ""))
	require(slices.Contains(strings.Fields(read("/proc/cmdline")), "tg004.lab=1"))
	check(syscall.Mount("cgroup2", "/cg", "cgroup2", 0, ""))
	check(os.WriteFile("/cg/cgroup.subtree_control", []byte("+memory +cpu +pids"), 0))
	check(os.Mkdir("/cg/test", 0755))
	check(os.WriteFile("/cg/test/memory.max", []byte("100663296"), 0))
	check(os.WriteFile("/cg/test/pids.max", []byte("64"), 0))
	fmt.Println(strings.Split(read("/proc/meminfo"), "\n")[0])
	fd, e := os.Open("/cg/test")
	check(e)
	for _, mode := range []string{"vm", "throttled"} {
		if mode == "throttled" {
			if runtime.NumCPU() != 1 {
				break
			}
			check(os.WriteFile("/cg/test/cpu.max", []byte("50000 100000"), 0))
			fmt.Println("extra trial: half CPU quota")
		}
		cmd := exec.Command("/init", mode)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}, UseCgroupFD: true, CgroupFD: int(fd.Fd())}
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		check(cmd.Run())
		for _, name := range []string{"memory.peak", "memory.events", "pids.peak", "cpu.stat"} {
			fmt.Println(name, strings.ReplaceAll(read("/cg/test/"+name), "\n", " "))
		}
		require(strings.Contains(read("/cg/test/memory.events"), "oom_kill 0"))
	}
	fmt.Println("LIMITS PASS")
	check(syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF))
}

func main() {
	if os.Geteuid() == 0 {
		guest()
		return
	}
	if os.Args[1] == "prepare" {
		prepare()
		return
	}
	check(json.Unmarshal([]byte(read("fixtures/requests")), &samples))
	fmt.Println("cpus", runtime.NumCPU())
	if os.Args[1] == "native" {
		load(direct, 1, 3)
		for _, n := range []int{1, 2, 4, 8, 16} {
			load(launcher, n, 3)
		}
		burst(false)
		burst(true)
		if runtime.NumCPU() == 1 {
			faults()
		}
	} else if os.Args[1] == "throttled" {
		load(launcher, 8, 1)
	} else {
		for _, n := range []int{1, 4, 8, 16} {
			load(launcher, n, 1)
			if n == 8 && runtime.NumCPU() == 1 {
				burst(false)
				burst(true)
			}
			fmt.Println("cumulative_peak_bytes", read("/cg/test/memory.peak"), "tasks", read("/cg/test/pids.peak"))
		}
	}
}
