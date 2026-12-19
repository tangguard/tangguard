//go:build ignore

// PID 1 only in the isolated QEMU guest. Only the lifecycle fixture
// attaches a block device, backed by a disposable file.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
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
	test := "^TestResourceLab$"
	stage := ""
	for _, field := range strings.Fields(read("/proc/cmdline")) {
		if value, ok := strings.CutPrefix(field, "tg006.stage="); ok {
			stage = value
		}
	}
	if stage != "" {
		if stage != "seed" && stage != "resume" {
			panic("invalid lifecycle stage")
		}
		modules, err := os.ReadDir("/modules")
		check(err)
		for _, m := range modules {
			data, err := os.ReadFile("/modules/" + m.Name())
			check(err)
			var empty byte
			_, _, errno := syscall.Syscall(syscall.SYS_INIT_MODULE, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), uintptr(unsafe.Pointer(&empty)))
			if errno != 0 {
				panic(m.Name() + ": " + errno.Error())
			}
		}
		check(syscall.Mount("/dev/vda", "/state", "ext4", syscall.MS_NODEV|syscall.MS_NOSUID|syscall.MS_NOEXEC, ""))
		check(os.Chown("/state", 65534, 65534))
		test = "^TestAuthorizationLifecycle$"
	}
	cmd := exec.Command("/lab", "-test.run", test, "-test.v", "-test.timeout", "15m")
	cmd.Env = []string{"TG_PROFILE=vm", "GOMAXPROCS=1", "HOME=/tmp", "PATH=/usr/bin", "TG_CONTINUITY=" + stage}
	cmd.Dir = "/tmp"
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}, UseCgroupFD: true, CgroupFD: int(fd.Fd())}
	err = cmd.Run()
	for _, name := range []string{"memory.peak", "memory.events", "cpu.stat"} {
		fmt.Println(name, strings.ReplaceAll(read(cg+"/lab/"+name), "\n", " "))
	}
	check(err)
	if stage != "" {
		check(syscall.Unmount("/state", 0))
	}
	if !strings.Contains(read(cg+"/lab/memory.events"), "oom_kill 0") {
		panic("guest OOM")
	}
	fmt.Println("TG006 PASS")
	check(syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF))
}
