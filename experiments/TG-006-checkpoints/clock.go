//go:build linux

// Probe read-only kernel time evidence. No time value is set or logged.
package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

func main() {
	var tx syscall.Timex // modes == 0: query only
	state, err := syscall.Adjtimex(&tx)
	fmt.Printf("adjtimex state=%d status=%#x maxerror_us=%d error=%v\n", state, tx.Status, tx.Maxerror, err)
	const clockBoottime = 7
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockBoottime, uintptr(unsafe.Pointer(&ts)), 0)
	fmt.Printf("CLOCK_BOOTTIME available=%t\n", errno == 0)
}
