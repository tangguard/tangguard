// Linux-only, single-threaded confinement boundary. No request parsing here.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__) && !defined(__ILP32__)
#define ARCH AUDIT_ARCH_X86_64
#define LIB "/lib/x86_64-linux-gnu/"
#define LOADER "/lib64/ld-linux-x86-64.so.2"
#elif defined(__aarch64__) && defined(__AARCH64EL__)
#define ARCH AUDIT_ARCH_AARCH64
#define LIB "/lib/aarch64-linux-gnu/"
#define LOADER "/lib/ld-linux-aarch64.so.1"
#else
#error Unsupported worker architecture
#endif

#define TANG "/usr/libexec/tangd"
#define REQUIRE(ok) do { if (!(ok)) _exit(125); } while (0)

static void allow(int rules, const char *path, uint64_t rights, int key)
{
    int fd = open(path, O_PATH | O_CLOEXEC | (key ? O_NOFOLLOW : 0));
    REQUIRE(fd >= 0);
    if (key) {
        struct stat st;
        REQUIRE(fstat(fd, &st) == 0 && st.st_mode == (S_IFREG | 0400) &&
                st.st_uid == geteuid() && st.st_nlink == 1);
    }
    struct landlock_path_beneath_attr rule = {
        .parent_fd = fd, .allowed_access = rights
    };
    REQUIRE(syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH,
                    &rule, 0) == 0);
    REQUIRE(close(fd) == 0);
}

static void confine_files(void)
{
    REQUIRE(syscall(SYS_landlock_create_ruleset, NULL, 0,
                    LANDLOCK_CREATE_RULESET_VERSION) >= 6);
    const struct landlock_ruleset_attr policy = {
        // All filesystem rights through ABI 6, including REFER and TRUNCATE.
        .handled_access_fs = (LANDLOCK_ACCESS_FS_IOCTL_DEV << 1) - 1,
        .scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL,
    };
    int rules = syscall(SYS_landlock_create_ruleset, &policy, sizeof(policy), 0);
    REQUIRE(rules >= 0);
    allow(rules, ".", LANDLOCK_ACCESS_FS_READ_DIR, 0);
    allow(rules, "ES512.jwk", LANDLOCK_ACCESS_FS_READ_FILE, 1);
    allow(rules, "ECMR.jwk", LANDLOCK_ACCESS_FS_READ_FILE, 1);
    allow(rules, TANG, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE, 0);
    allow(rules, LOADER, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE, 0);
    static const char *const libs[] = {
        LIB "libc.so.6", LIB "libcrypto.so.3", LIB "libhttp_parser.so.2.9",
        LIB "libjansson.so.4", LIB "libjose.so.0", LIB "libz.so.1", LIB "libzstd.so.1"
    };
    for (size_t i = 0; i < sizeof(libs) / sizeof(libs[0]); i++)
        allow(rules, libs[i], LANDLOCK_ACCESS_FS_READ_FILE, 0);
    REQUIRE(syscall(SYS_landlock_restrict_self, rules, 0) == 0);
    REQUIRE(close(rules) == 0);
}

#define PERMIT(name) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##name, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

static void confine_calls(void)
{
    static struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        // Landlock additionally restricts exec and file access. No sockets,
        // fork, metadata changes, descriptor import, signals to peers or io_uring.
        PERMIT(execve), PERMIT(exit), PERMIT(exit_group),
        PERMIT(read), PERMIT(write), PERMIT(writev), PERMIT(pread64),
        PERMIT(openat), PERMIT(close), PERMIT(getdents64), PERMIT(lseek),
        PERMIT(newfstatat), PERMIT(fstat), PERMIT(statx), PERMIT(readlinkat),
        PERMIT(faccessat), PERMIT(faccessat2),
        PERMIT(brk), PERMIT(mmap), PERMIT(mprotect), PERMIT(munmap),
        PERMIT(mremap), PERMIT(madvise), PERMIT(futex),
        PERMIT(set_tid_address), PERMIT(set_robust_list), PERMIT(rseq),
        PERMIT(rt_sigaction), PERMIT(rt_sigprocmask), PERMIT(rt_sigreturn),
        PERMIT(getrandom), PERMIT(getpid), PERMIT(gettid), PERMIT(clock_gettime),
        PERMIT(getuid), PERMIT(geteuid), PERMIT(getgid), PERMIT(getegid),
#ifdef __x86_64__
        PERMIT(arch_prctl), PERMIT(access), PERMIT(readlink),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    };
    struct sock_fprog program = { .len = sizeof(code) / sizeof(code[0]), .filter = code };
    REQUIRE(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0);
}

int main(int argc, char **argv)
{
    (void)argv;
    struct stat st;
    REQUIRE(argc == 1 && getuid() != 0 && getuid() == geteuid());
    REQUIRE(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    REQUIRE(setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}) == 0);
    REQUIRE(fstat(3, &st) == 0 && st.st_uid == geteuid() && st.st_mode == (S_IFDIR | 0500));
    REQUIRE(fchdir(3) == 0 && close_range(3, ~0U, 0) == 0);
    confine_files();
    confine_calls();
    char *const args[] = {TANG, ".", NULL};
    char *const env[] = {"LC_ALL=C", NULL};
    execve(TANG, args, env);
    _exit(126);
}
