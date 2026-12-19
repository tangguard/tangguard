package authorization

import (
	"syscall"
	"time"
	"unsafe"
)

// HostClock assumes the administrator provides synchronized UTC. Trusted
// means usable under that contract, not evidence for cross-host grouping.
// Go's monotonic clock excludes suspend on Linux; CLOCK_BOOTTIME includes it.
func HostClock() Clock {
	const clockBoottime = 7
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockBoottime, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 || ts.Sec < 0 || ts.Nsec < 0 || ts.Nsec >= 1e9 {
		return Clock{}
	}
	now := time.Now().UTC()
	elapsed := time.Duration(ts.Nano())
	return Clock{UTC: now, Elapsed: elapsed, Trusted: timestamp(now) && elapsed >= 0}
}
