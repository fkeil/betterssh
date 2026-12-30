/* The C code in the TLS library below reqwest is compiled with this in front of it. Since glibc 2.38 its headers replace strtol and sscanf by
   functions that older versions do not have. bssh runs with glibc 2.34 and newer, and so has this program. */
#define _GNU_SOURCE
#include <features.h>
#undef __GLIBC_USE_C23_STRTOL
#define __GLIBC_USE_C23_STRTOL 0
#undef __GLIBC_USE_C2X_STRTOL
#define __GLIBC_USE_C2X_STRTOL 0
