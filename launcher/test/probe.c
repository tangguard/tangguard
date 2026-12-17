// Mounted in place of tangd only in the isolated worker fixture.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(ok) do { if (!(ok)) return __LINE__; } while (0)

int main(int argc, char **argv)
{
    struct stat st;
    CHECK(argc == 2 && !strcmp(argv[1], ".") && getuid() != 0);
    CHECK(!getenv("TG_CANARY") && !strcmp(getenv("LC_ALL"), "C"));
    CHECK(fstat(3, &st) == -1 && errno == EBADF);
    CHECK(fstat(9, &st) == -1 && errno == EBADF);
    CHECK(open("ES512.jwk", O_RDONLY) >= 0);
    CHECK(open("ECMR.jwk", O_RDONLY) >= 0);
    CHECK(open("../other", O_RDONLY) == -1 && errno == EACCES);
    CHECK(open("/etc/passwd", O_RDONLY) == -1 && errno == EACCES);
    CHECK(open("../other", O_WRONLY) == -1 && errno == EACCES);
    CHECK(chmod("../other", 0600) == -1 && errno == EPERM);
    CHECK(socket(AF_UNIX, SOCK_STREAM, 0) == -1 && errno == EPERM);
    CHECK(socket(AF_INET, SOCK_STREAM, 0) == -1 && errno == EPERM);
    CHECK(kill(getpid(), 0) == -1 && errno == EPERM);
    CHECK(fork() == -1 && errno == EPERM);
    return 0;
}
