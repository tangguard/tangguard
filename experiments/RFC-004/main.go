package main

import (
	"fmt"
	"os"
	"sort"
	"syscall"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

const deadline = 2000000000

func change(v *snapshot, until int64) {
	v.Revision++
	v.LastAction = "deny"
	if until == 0 {
		v.LastAction = "clear-denial"
	}
	v.Devices[0].Until = until
}

func verify(v snapshot, revision int, until int64, action string) {
	if v.Revision != revision || v.Devices[0].Until != until || v.LastAction != action {
		panic("inconsistent revision or deadline")
	}
}

func measure(dir, kind string, n int) {
	s, err := open(dir, kind, n)
	must(err)
	s.close()
	start := time.Now()
	s, err = open(dir, kind, 0)
	must(err)
	load := time.Since(start)
	defer s.close()
	v, err := s.load()
	must(err)
	var samples []int
	for i := range 31 {
		change(&v, deadline+int64(i))
		start = time.Now()
		must(s.save(v, 0, func() {}))
		samples = append(samples, int(time.Since(start).Microseconds()))
	}
	sort.Ints(samples)
	info, err := os.Stat(s.path)
	must(err)
	fmt.Printf("%s n=%d load_us=%d write_us_median=%d p95=%d bytes=%d\n", kind, n, load.Microseconds(), samples[15], samples[29], info.Size())
}

// Only invoked on the lab guest's disposable ext4 mount. SIGKILL tests use
// the same save hook in a child process on an isolated temporary directory.
func main() {
	if os.Getenv("RFC004_GUEST") != "1" || os.Getppid() != 1 {
		panic("guest only")
	}
	phase := os.Args[1]
	for _, kind := range []string{"json", "sqlite"} {
		count := 0
		if phase == "seed" {
			count = 10
		}
		s, err := open("/state", kind, count)
		must(err)
		v, err := s.load()
		must(err)
		switch phase {
		case "seed":
			change(&v, deadline)
			must(s.save(v, 0, func() {}))
		case "json", "sqlite":
			verify(v, 2, deadline, "deny")
			if phase == kind {
				change(&v, 0)
				must(s.save(v, 0, func() {
					fmt.Println("CUT", kind)
					must(syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART))
				}))
			}
		case "check":
			verify(v, 2, deadline, "deny")
		case "verify":
			verify(v, 2, deadline, "deny")
			for _, n := range []int{10, 100, 1000} {
				dir, err := os.MkdirTemp("/state", "bench")
				must(err)
				measure(dir, kind, n)
			}
		case "full", "readonly":
			verify(v, 2, deadline, "deny")
			change(&v, 0)
			if err = s.save(v, 0, func() {}); err == nil {
				panic("unexpected write success")
			}
			fmt.Println(phase, kind, err)
		default:
			panic("unknown phase")
		}
		s.close()
	}
	fmt.Println("DONE", phase)
}
