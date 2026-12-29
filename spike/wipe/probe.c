#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
/* The key is kept only inverted, and compared byte by byte, so the probe never makes a copy. */
static volatile uint8_t inverted[32];

static uint8_t mix(uint64_t *s) {
    *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17;
    return (uint8_t)(*s >> 32);
}
/* Writes a fresh key to out, one byte at a time, and remembers its inverse. */
void probe_new_key(uint64_t seed, uint8_t *out, size_t n) {
    uint64_t s = seed * 0x9E3779B97F4A7C15ull + 1;
    for (size_t i = 0; i < n && i < 32; i++) {
        volatile uint8_t *o = out + i;
        uint8_t b = mix(&s);
        *o = b;
        inverted[i] = (uint8_t)~b;
    }
}
uint64_t probe_addr(const uint8_t *p, size_t n) { (void)n; return (uint64_t)(uintptr_t)p; }
/* How many of the n bytes at addr are not zero, read through a volatile pointer. */
uint64_t probe_nonzero(uint64_t addr, uint64_t n) {
    const volatile uint8_t *p = (const volatile uint8_t *)(uintptr_t)addr;
    uint64_t c = 0;
    for (uint64_t i = 0; i < n; i++) c += p[i] != 0;
    return c;
}
static struct { unsigned long lo, hi; } region[512];
static int regions;
/* Lists the readable, writable mappings. Called before a case, so its deep frames bury nothing. */
void probe_prepare(void) {
    static char maps[1 << 18];
    int fd = open("/proc/self/maps", O_RDONLY);
    size_t len = 0; ssize_t r;
    while (fd >= 0 && (r = read(fd, maps + len, sizeof maps - 1 - len)) > 0) len += (size_t)r;
    if (fd >= 0) close(fd);
    maps[len] = 0;
    regions = 0;
    for (char *l = maps; l && *l && regions < 512; l = strchr(l, '\n'), l = l ? l + 1 : NULL) {
        char perm[5];
        const char *eol = strchr(l, '\n'), *vv = strstr(l, "[v");
        if (sscanf(l, "%lx-%lx %4s", &region[regions].lo, &region[regions].hi, perm) != 3) continue;
        if (perm[0] == 'r' && perm[1] == 'w' && !(vv && (!eol || vv < eol))) regions++;
    }
}
static unsigned long last;
static int last_region;
/* Copies of key bytes 16..32 in heap, stack and data. A leaf with a tiny frame: it leaves the dead
   stack as the case left it. Bytes 0..16 are skipped because free() reuses them for its lists. */
uint64_t probe_copies(void) {
    uint64_t found = 0;
    for (int r = 0; r < regions; r++)
        for (unsigned long p = region[r].lo; p + 16 <= region[r].hi; p++) {
            const volatile uint8_t *m = (const volatile uint8_t *)p;
            int i = 0;
            while (i < 16 && m[i] == (uint8_t)~inverted[16 + i]) i++;
            if (i == 16) { found++; last = p - 16; last_region = r; }
        }
    return found;
}
/* Where the last copy was: 0 none, 1 this thread's stack, 2 brk heap, 3 another mapping. */
uint32_t probe_where(uint64_t found) {
    unsigned long here = (unsigned long)&found, brk = (unsigned long)sbrk(0);
    if (!found) return 0;
    if (region[last_region].lo <= here && here < region[last_region].hi) return 1;
    return region[last_region].hi == brk ? 2 : 3;
}
