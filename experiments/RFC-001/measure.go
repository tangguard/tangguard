package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// Linux /proc in the isolated container PID namespace. Summed RSS double
// counts shared pages. A process can exit between directory scan and read.
func sample() (count, kib int) {
	files, err := filepath.Glob("/proc/[0-9]*/stat")
	check(err)
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		f := strings.Fields(string(b))
		if len(f) < 24 || f[1] != "(tangd)" {
			continue
		}
		count++
		pages, err := strconv.Atoi(f[23])
		check(err)
		kib += pages * os.Getpagesize() / 1024
	}
	return
}

func settled(want int) int {
	deadline := time.Now().Add(timeout)
	for {
		n, kib := sample()
		if n == want {
			return kib
		}
		if time.Now().After(deadline) {
			panic(fmt.Sprintf("found %d tangd processes, want %d", n, want))
		}
		time.Sleep(time.Millisecond)
	}
}

func idle(mode string, devices int, listening bool) {
	want := 0
	if listening {
		want = devices
	}
	rss := settled(want)
	pss := 0
	files, err := filepath.Glob("/proc/[0-9]*/comm")
	check(err)
	for _, file := range files {
		name, err := os.ReadFile(file)
		if err != nil || string(name) != "tangd\n" {
			continue
		}
		b, err := os.ReadFile(filepath.Dir(file) + "/smaps_rollup")
		if err != nil {
			pss = -1
			break
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "Pss:") {
				k, err := strconv.Atoi(strings.Fields(line)[1])
				check(err)
				pss += k
			}
		}
	}
	fmt.Printf("%s idle devices=%d processes=%d rss_KiB=%d pss_KiB=%d\n", mode, devices, want, rss, pss)
}

// CPU of waited-for exec children, or listener + its reaped children.
// Linux on amd64 reports /proc stat CPU fields in 100 ticks per second.
func cpu(workers []*worker) float64 {
	if workers[0].listener == nil {
		var usage syscall.Rusage
		check(syscall.Getrusage(syscall.RUSAGE_CHILDREN, &usage))
		return float64(usage.Utime.Nano()+usage.Stime.Nano()) / 1e6
	}
	ticks := 0
	for _, w := range workers {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", w.listener.Process.Pid))
		check(err)
		for _, s := range strings.Fields(string(b))[13:17] {
			n, err := strconv.Atoi(s)
			check(err)
			ticks += n
		}
	}
	return float64(ticks * 10)
}

func measure(mode, op string, workers []*worker, x [2]exchange, load int) {
	const total = 200
	durations := make([]time.Duration, total)
	var peakN, peakKiB int
	done := make(chan struct{})
	var sampler sync.WaitGroup
	sampler.Go(func() {
		t := time.NewTicker(5 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				n, kib := sample()
				peakN = max(n, peakN)
				peakKiB = max(kib, peakKiB)
			}
		}
	})
	baseline := cpu(workers)
	begin := time.Now()
	var wg sync.WaitGroup
	for i := range load {
		wg.Go(func() {
			for j := i; j < total; j += load {
				t := time.Now()
				workers[j%2].expect(x[j%2], 200)
				durations[j] = time.Since(t)
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(begin)
	close(done)
	sampler.Wait()
	if mode == "listen" {
		settled(2)
	} else {
		settled(0)
	}
	perCall := (cpu(workers) - baseline) / total
	slices.Sort(durations)
	fmt.Printf("%s %s %3d %.2f %.2f %.2f %.2f %.0f %d %d\n", mode, op, load,
		ms(durations[99]), ms(durations[189]), ms(durations[197]), perCall, total/elapsed.Seconds(), peakN, peakKiB)
}

func checkStorage(root string) {
	for _, kind := range []string{"missing", "empty", "corrupt", "unreadable", "writable"} {
		dir := root + "/" + kind
		if kind != "missing" {
			check(os.Mkdir(dir, 0700))
			defer os.Chmod(dir, 0700)
		}
		switch kind {
		case "corrupt":
			check(os.WriteFile(dir+"/invalid.jwk", []byte("{"), 0400))
		case "unreadable":
			check(os.Chmod(dir, 0))
		}
		if kind == "empty" || kind == "corrupt" {
			check(os.Chmod(dir, 0500))
		}
		w := start(dir, 0)
		status, _, _, err := w.call(context.Background(), advertisement)
		if kind == "missing" {
			if err == nil {
				panic("expected missing path failure")
			}
			continue
		}
		if kind == "unreadable" {
			check(os.Chmod(dir, 0700))
		}
		files, err := os.ReadDir(dir)
		check(err)
		want := 0
		if kind == "corrupt" {
			want = 1
		}
		if kind == "writable" {
			want = 2
		}
		fmt.Printf("storage %s HTTP=%d files=%d\n", kind, status, len(files))
		check(err)
		if len(files) != want || (kind == "writable" && status != 200) || (kind != "writable" && status != 500) {
			panic("unexpected key creation behavior")
		}
	}
}

// Fault injection only. A FIFO hangs key loading until the worker is killed.
// The production registry must reject non-regular files before starting Tang.
func checkAdmission(root string, healthy *worker) {
	dir := root + "/stall"
	check(os.Mkdir(dir, 0700))
	check(syscall.Mkfifo(dir+"/stall.jwk", 0600))
	w := start(dir, 0)
	slots := make(chan struct{}, 8)
	busy := errors.New("at capacity")
	run := func(ctx context.Context, w *worker) error {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			return busy
		}
		status, _, _, err := w.call(ctx, advertisement)
		if err == nil && status != 200 {
			panic("unexpected HTTP response")
		}
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for range cap(slots) {
		wg.Go(func() {
			if run(ctx, w) == nil || ctx.Err() == nil {
				panic("worker did not wait for cancellation")
			}
		})
	}
	settled(cap(slots))
	for range 92 {
		if run(ctx, healthy) != busy {
			panic("exceeded worker limit")
		}
	}
	cancel()
	wg.Wait()
	settled(0)
	ctx, expire := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer expire()
	if run(ctx, w) == nil || ctx.Err() != context.DeadlineExceeded {
		panic("deadline not enforced")
	}
	settled(0)
	check(run(context.Background(), healthy))
	fmt.Println("exec capacity=8 rejected=92 cancellation=pass deadline=pass recovery=pass")
}

func shutdown(mode string, workers []*worker, healthy exchange) {
	// Hold a real worker waiting on an incomplete request. The other device
	// must still recover. Kill the worker, then check the process namespace.
	w := workers[0]
	var stop func()
	if mode == "exec" {
		ctx, cancel := context.WithCancel(context.Background())
		cmd := exec.CommandContext(ctx, tangd, w.dir)
		in, err := cmd.StdinPipe()
		check(err)
		check(cmd.Start())
		defer in.Close()
		settled(1)
		stop = func() {
			cancel()
			if cmd.Wait() == nil {
				panic("blocked child unexpectedly succeeded")
			}
		}
	} else {
		conn, err := net.DialTimeout("tcp", w.addr, timeout)
		check(err)
		defer conn.Close()
		settled(len(workers) + 1)
		stop = w.stop
	}
	workers[1].expect(healthy, 200)
	begin := time.Now()
	stop()
	if mode == "exec" {
		settled(0)
	} else {
		settled(len(workers) - 1)
	}
	active := time.Since(begin)
	workers[1].expect(healthy, 200)
	begin = time.Now()
	for _, other := range workers[1:] {
		other.stop()
	}
	settled(0)
	fmt.Printf("%s active_stop_ms=%.2f idle_stop_99_ms=%.2f residual=0\n", mode, ms(active), ms(time.Since(begin)))
}
