/*
 * Neutralise les anti-debug classiques Linux par LD_PRELOAD.
 *
 *   gcc -shared -fPIC ptrace_hook.c -o hook.so -ldl
 *   LD_PRELOAD=./hook.so ./binaire
 *   gdb : set environment LD_PRELOAD=./hook.so   (puis run)
 *
 * Ne marche PAS si le binaire est statique ou fait le syscall directement (instruction `syscall`)
 * -> dans ce cas : patcher (reverse/patch.py) ou, dans gdb :
 *      catch syscall ptrace
 *      commands
 *        set $rax = 0
 *        continue
 *      end
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* ptrace(PTRACE_TRACEME) renvoie -1 sous débogueur : on renvoie toujours 0 */
long ptrace(int request, ...) { return 0; }

/* certains binaires lisent /proc/self/status (TracerPid) : on redirige vers un faux fichier */
FILE *fopen(const char *path, const char *mode) {
    static FILE *(*real)(const char *, const char *) = NULL;
    if (!real) real = dlsym(RTLD_NEXT, "fopen");
    if (path && strstr(path, "/proc/self/status")) return real("/dev/null", mode);
    return real(path, mode);
}

/* anti-debug par chronométrage : on fige le temps (décommenter si besoin) */
/*
time_t time(time_t *t) { if (t) *t = 0; return 0; }
int clock_gettime(clockid_t c, struct timespec *ts) { ts->tv_sec = 0; ts->tv_nsec = 0; return 0; }
*/

/* espionner les comparaisons : affiche ce que le binaire compare (souvent le flag !) */
int strcmp(const char *a, const char *b) {
    static int (*real)(const char *, const char *) = NULL;
    if (!real) real = dlsym(RTLD_NEXT, "strcmp");
    fprintf(stderr, "[strcmp] \"%s\" vs \"%s\"\n", a, b);
    return real(a, b);
}

int memcmp(const void *a, const void *b, size_t n) {
    static int (*real)(const void *, const void *, size_t) = NULL;
    if (!real) real = dlsym(RTLD_NEXT, "memcmp");
    fprintf(stderr, "[memcmp %zu] ", n);
    for (size_t i = 0; i < n && i < 64; i++) fputc(((const char *)b)[i] >= 32 && ((const char *)b)[i] < 127 ? ((const char *)b)[i] : '.', stderr);
    fputc('\n', stderr);
    return real(a, b, n);
}
