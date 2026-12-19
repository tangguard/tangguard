//go:build ignore

// PID 1 only in the diskless test guest; no block or network devices.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func read(path string) string {
	data, err := os.ReadFile(path)
	check(err)
	return strings.TrimSpace(string(data))
}

func main() {
	if os.Getpid() != 1 {
		panic("guest init only")
	}
	check(syscall.Mount("proc", "/proc", "proc", 0, ""))
	if !strings.Contains(read("/proc/cmdline"), "tg006.lab=1") {
		panic("missing guest marker")
	}
	check(syscall.Mount("devtmpfs", "/dev", "devtmpfs", 0, ""))
	const cg = "/sys/fs/cgroup"
	check(syscall.Mount("cgroup2", cg, "cgroup2", 0, ""))
	check(os.WriteFile(cg+"/cgroup.subtree_control", []byte("+memory +cpu"), 0))
	check(os.Mkdir(cg+"/lab", 0755))
	fd, err := os.Open(cg + "/lab")
	check(err)
	fmt.Println(strings.Split(read("/proc/meminfo"), "\n")[0])
	cmd := exec.Command("/lab", "-test.run", "^TestResourceLab$", "-test.v", "-test.timeout", "15m")
	cmd.Env = []string{"TG_PROFILE=vm", "GOMAXPROCS=1", "HOME=/tmp", "PATH=/usr/bin"}
	cmd.Dir = "/tmp"
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}, UseCgroupFD: true, CgroupFD: int(fd.Fd())}
	err = cmd.Run()
	for _, name := range []string{"memory.peak", "memory.events", "cpu.stat"} {
		fmt.Println(name, strings.ReplaceAll(read(cg+"/lab/"+name), "\n", " "))
	}
	check(err)
	if !strings.Contains(read(cg+"/lab/memory.events"), "oom_kill 0") {
		panic("guest OOM")
	}
	fmt.Println("TG006 PASS")
	check(syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF))
}
