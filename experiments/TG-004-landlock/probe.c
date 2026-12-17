// Disposable AMD64 initramfs probe, not a production launcher.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)

static void allow(int fd, const char *path, unsigned long long rights)
{
    struct landlock_path_beneath_attr rule = {
        .parent_fd = open(path, O_PATH | O_CLOEXEC),
        .allowed_access = rights
    };
    CHECK(rule.parent_fd >= 0);
    CHECK(syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) == 0);
    close(rule.parent_fd);
}

static int restrict_worker(const char *dir)
{
    int abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    CHECK(abi >= 1);
    struct landlock_ruleset_attr policy = {
        .handled_access_fs = (LANDLOCK_ACCESS_FS_REFER - 1)
    };
    if (abi >= 2) policy.handled_access_fs |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) policy.handled_access_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    int fd = syscall(SYS_landlock_create_ruleset, &policy, sizeof(policy.handled_access_fs), 0);
    CHECK(fd >= 0);
    allow(fd, dir, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR);
    allow(fd, "/usr/libexec/tangd", LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE);
    allow(fd, "/lib/x86_64-linux-gnu", LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE);
    allow(fd, "/lib64", LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE);
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    CHECK(syscall(SYS_landlock_restrict_self, fd, 0) == 0);
    close(fd);
    return abi;
}

// Demonstrate composition for two specific calls, not a complete syscall policy.
static void filter_sample(void)
{
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_chmod, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof(code)/sizeof(code[0]), .filter = code };
    CHECK(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0);
}

#ifdef RESOURCE_LAB
int main(int argc, char **argv)
{
    CHECK(argc == 2 && getuid() != 0);
    CHECK(restrict_worker(argv[1]) >= 6);
    filter_sample();
    execl("/usr/libexec/tangd", "tangd", argv[1], NULL);
    return 1;
}
#else
static const struct sockaddr_un address = { .sun_family = AF_UNIX, .sun_path = "B/test.sock" };

static void worker(int filtered)
{
    if (getuid() == 0) {
        CHECK(setgroups(0, NULL) == 0);
        CHECK(setgid(65534) == 0);
        CHECK(setuid(65534) == 0);
    }
    // Same owner, same permissions, positive control before confinement.
    int prior = open("B/marker", O_RDONLY | O_CLOEXEC);
    CHECK(prior >= 0);
    int writable = open("B/marker", O_WRONLY);
    CHECK(writable >= 0);
    close(writable);
    printf("ABI=%d uid=%d ", restrict_worker("A"), getuid());
    if (filtered) filter_sample();
    int own = open("A/ES512.jwk", O_RDONLY);
    CHECK(own >= 0);
    close(own);
    CHECK(open("B/marker", O_RDONLY) == -1 && errno == EACCES);
    CHECK(open("B/marker", O_WRONLY) == -1 && errno == EACCES);
    char ch;
    CHECK(read(prior, &ch, 1) == 1);
    close(prior);
    // Only the synthetic marker is mutated, never a key.
    int mode = chmod("B/marker", 0640);
    if (filtered) CHECK(mode == -1 && errno == EPERM);
    int truncation = truncate("B/marker", 0);
    CHECK(truncation == -1 && errno == EACCES);
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (filtered) CHECK(sock == -1 && errno == EPERM);
    int connected = sock >= 0 && connect(sock, (const struct sockaddr *)&address, sizeof(address)) == 0;
    printf("filter=%d sibling_rw=denied inherited_read=allowed chmod=%d truncate=%d unix_connected=%d\n",
           filtered, mode, truncation, connected);
    if (sock >= 0) close(sock);
    execl("/usr/libexec/tangd", "tangd", "A", NULL);
    perror("exec");
    exit(1);
}

static void exchange(int filtered, int server)
{
    int request[2], response[2];
    CHECK(pipe(request) == 0 && pipe(response) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        close(server);
        close(request[1]);
        close(response[0]);
        CHECK(dup2(request[0], STDIN_FILENO) >= 0);
        CHECK(dup2(response[1], STDOUT_FILENO) >= 0);
        close(request[0]);
        close(response[1]);
        worker(filtered);
    }
    close(request[0]);
    close(response[1]);
    const char msg[] = "GET /adv HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    CHECK(write(request[1], msg, sizeof(msg)-1) == sizeof(msg)-1);
    close(request[1]);
    char buf[16384] = {0};
    size_t n = 0;
    for (;;) {
        CHECK(n < sizeof(buf)-1);
        ssize_t got = read(response[0], buf+n, sizeof(buf)-1-n);
        CHECK(got >= 0);
        if (!got) break;
        n += got;
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
    char *http = strchr(buf, '\n');
    CHECK(http && !strncmp(buf, "ABI=", 4));
    *http++ = 0;
    puts(buf);
    CHECK(!strncmp(http, "HTTP/1.1 200 ", 13) && strstr(http, "\"payload\""));
    puts("LANDLOCK PASS advertisement=200");
}

int main(void)
{
    setbuf(stdout, NULL);
    struct utsname kernel;
    CHECK(uname(&kernel) == 0);
    printf("kernel=%s\n", kernel.release);
    int server = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(server >= 0);
    CHECK(bind(server, (const struct sockaddr *)&address, sizeof(address)) == 0);
    CHECK(chown(address.sun_path, 65534, 65534) == 0 && chmod(address.sun_path, 0600) == 0);
    CHECK(listen(server, 2) == 0);
    exchange(0, server);
    exchange(1, server);
    puts("BOTH PASS");
    if (getpid() == 1 && getuid() == 0) reboot(RB_POWER_OFF);
    return 0;
}
#endif
