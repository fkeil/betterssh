/* Loaded into a finished program with LD_PRELOAD, for client/native.py: a name server that is slow, fails or changes its mind.
   $NAMES is a file with a number of seconds to wait and then the address of every name that ends in .test, or a `-` for none. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    static int (*real)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
    const char *names = getenv("NAMES");
    size_t n = node ? strlen(node) : 0;
    char address[64] = "-";
    unsigned wait = 0;
    if (!real) *(void **)&real = dlsym(RTLD_NEXT, "getaddrinfo");
    if (!names || n < 5 || strcmp(node + n - 5, ".test") != 0) return real(node, service, hints, res);
    FILE *f = fopen(names, "r");
    if (f) {
        if (fscanf(f, "%u %63s", &wait, address) != 2) strcpy(address, "-");
        fclose(f);
    }
    sleep(wait);
    return address[0] == '-' ? EAI_AGAIN : real(address, service, hints, res);
}
