#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include "internal.h"

int libcrashdiag_sys_open_readonly(const char* path) {
#if defined(SYS_openat)
  return (int)syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
#elif defined(__NR_openat)
  return (int)syscall(__NR_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
#elif defined(SYS_open)
  return (int)syscall(SYS_open, path, O_RDONLY | O_CLOEXEC, 0);
#elif defined(__NR_open)
  return (int)syscall(__NR_open, path, O_RDONLY | O_CLOEXEC, 0);
#else
  errno = ENOSYS;
  return -1;
#endif
}

ssize_t libcrashdiag_sys_read(int fd, void* buffer, size_t size) {
#if defined(SYS_read)
  return syscall(SYS_read, fd, buffer, size);
#elif defined(__NR_read)
  return syscall(__NR_read, fd, buffer, size);
#else
  errno = ENOSYS;
  return -1;
#endif
}

ssize_t libcrashdiag_sys_pread(int fd, void* buffer, size_t size,
                               uint64_t offset) {
#if defined(SYS_pread64)
  return syscall(SYS_pread64, fd, buffer, size, (off_t)offset);
#elif defined(__NR_pread64)
  return syscall(__NR_pread64, fd, buffer, size, (off_t)offset);
#elif defined(SYS_pread)
  return syscall(SYS_pread, fd, buffer, size, (off_t)offset);
#elif defined(__NR_pread)
  return syscall(__NR_pread, fd, buffer, size, (off_t)offset);
#else
  errno = ENOSYS;
  return -1;
#endif
}

int libcrashdiag_sys_close(int fd) {
#if defined(SYS_close)
  return (int)syscall(SYS_close, fd);
#elif defined(__NR_close)
  return (int)syscall(__NR_close, fd);
#else
  errno = ENOSYS;
  return -1;
#endif
}
