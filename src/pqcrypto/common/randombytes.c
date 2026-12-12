// randombytes for the standalone keytool: the node tree declares randombytes()
// (src/pqcrypto/common/randombytes.h) and provides it from its own RNG, so a
// tool built outside the node supplies its own.
//
//   Android:                   getrandom(2) syscall, /dev/urandom fallback
//   iOS / macOS / BSD:         arc4random_buf (kernel CSPRNG, cannot fail)
//   Linux:                     getrandom(2) via syscall, no libc version floor
//   Windows:                   BCryptGenRandom  (links bcrypt)
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <stddef.h>
#include <stdint.h>

// The PQClean header renames randombytes -> PQCLEAN_randombytes, so the
// definition below must see it (this is how the signing code calls us).
#include "randombytes.h"

#if defined(_WIN32)

#include <windows.h>
#include <bcrypt.h>

int randombytes(uint8_t *output, size_t n) {
    NTSTATUS status =
        BCryptGenRandom(NULL, output, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return status == 0 ? 0 : 1;
}

#elif defined(__ANDROID__)

#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

static int android_read_urandom(uint8_t *output, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 1;
    }

    size_t done = 0;
    while (done < n) {
        ssize_t ret = read(fd, output + done, n - done);
        if (ret < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return 1;
        }
        if (ret == 0) {
            close(fd);
            return 1;
        }
        done += (size_t)ret;
    }

    close(fd);
    return 0;
}

int randombytes(uint8_t *output, size_t n) {
    if (n == 0) {
        return 0;
    }
#ifdef SYS_getrandom
    size_t done = 0;
    while (done < n) {
        long ret = syscall(SYS_getrandom, output + done, n - done, 0);
        if (ret > 0) {
            done += (size_t)ret;
            continue;
        }
        if (ret < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    if (done == n) {
        return 0;
    }
#endif
    return android_read_urandom(output, n);
}

#elif defined(__linux__)

#include <errno.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_getrandom
#error "this architecture has no SYS_getrandom; use the arc4random implementation"
#endif

int randombytes(uint8_t *output, size_t n) {
    size_t done = 0;
    while (done < n) {
        long ret = syscall(SYS_getrandom, output + done, n - done, 0);
        if (ret < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 1;
        }
        done += (size_t)ret;
    }
    return 0;
}

#elif defined(__APPLE__)

#include <stdlib.h>

int randombytes(uint8_t *output, size_t n) {
    arc4random_buf(output, n);
    return 0;
}

#else // FreeBSD, OpenBSD, and other arc4random platforms

#include <stdlib.h>

int randombytes(uint8_t *output, size_t n) {
    arc4random_buf(output, n);
    return 0;
}

#endif