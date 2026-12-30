/* For the client's own checks on Windows, which follow the same rule: client/os/windows.c, which repeats this. */
#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

/* What others may do with the file. Its owner is always checked. */
enum { NOTHING, THEY_READ, ANYBODY };
/* 0, or below it why the open file cannot be trusted. */
int32_t bssh_file_acl(void *file, int32_t others);
/* The path for the system's calls. 0 if it cannot be one. */
int32_t bssh_file_wide(const uint8_t *path, size_t n, wchar_t *to, size_t room);
