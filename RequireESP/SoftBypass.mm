// Soft client stealth — Free Fire iOS (Monite OB56)
// Does NOT guarantee no ban / no blacklist. Server behavior stays out of reach.
#include "fishhook/fishhook.h"
#include <dlfcn.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <time.h>
#include <sys/sysctl.h>
#include <mach-o/dyld.h>

#ifndef PT_DENY_ATTACH
#define PT_DENY_ATTACH 31
#endif
typedef char *caddr_t;
extern "C" int ptrace(int, pid_t, caddr_t, int);

#pragma mark - dyld path scrub

static void scrub_image_path(const char *needle) {
    if (!needle || !*needle) return;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *img = _dyld_get_image_name(i);
        if (img && strstr(img, needle)) {
            size_t len = strlen(img);
            if (len) memset((void *)img, 0, len);
        }
    }
}

static void scrub_tweak_names(void) {
    const char *names[] = {
        "FFPanel5656", "monite", "Monite", "MobileSubstrate",
        "libsubstrate", "TweakInject", "ellekit", "substitute", NULL
    };
    for (int i = 0; names[i]; i++) scrub_image_path(names[i]);
}

#pragma mark - access hide JB paths

static int (*orig_access)(const char *, int) = NULL;
static int fake_access(const char *path, int mode) {
    if (path) {
        static const char *blocked[] = {
            "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
            "/var/jb", "/Library/MobileSubstrate", "/usr/lib/TweakInject",
            "/usr/lib/libsubstrate", "frida", "cydia", "substrate", "ellekit", NULL
        };
        for (int i = 0; blocked[i]; i++) {
            if (strstr(path, blocked[i])) { errno = ENOENT; return -1; }
        }
    }
    return orig_access ? orig_access(path, mode) : access(path, mode);
}

#pragma mark - ptrace

static int (*orig_ptrace)(int, pid_t, caddr_t, int) = NULL;
static int fake_ptrace(int request, pid_t pid, caddr_t addr, int data) {
    if (request == PT_DENY_ATTACH) return 0;
    return orig_ptrace ? orig_ptrace(request, pid, addr, data) : 0;
}

#pragma mark - sysctl pass-through (no hard fail)

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static int fake_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                       void *newp, size_t newlen) {
    return orig_sysctl
        ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen)
        : sysctl(name, namelen, oldp, oldlenp, newp, newlen);
}

#pragma mark - getenv hide inject hints

static char *(*orig_getenv)(const char *) = NULL;
static char *fake_getenv(const char *name) {
    if (name && (!strcmp(name, "DYLD_INSERT_LIBRARIES") ||
                 !strcmp(name, "DYLD_FORCE_FLAT_NAMESPACE") ||
                 !strcmp(name, "_MSSafeMode")))
        return NULL;
    return orig_getenv ? orig_getenv(name) : getenv(name);
}

#pragma mark - SSL soft (optional; do not block game traffic)

typedef struct ssl_st SSL;
static long (*orig_SSL_get_verify_result)(SSL *) = NULL;
static long fake_SSL_get_verify_result(SSL *ssl) {
    if (orig_SSL_get_verify_result) (void)orig_SSL_get_verify_result(ssl);
    return 0;
}

#pragma mark - Soft clamps (call from aim/recoil paths)

extern "C" float SoftClampRecoil(float scale) {
    if (scale < 0.30f) scale = 0.30f;
    if (scale > 0.85f) scale = 0.85f;
    return scale * (0.95f + (float)(rand() % 100) / 1000.f);
}
extern "C" float SoftClampSpeed(float v) {
    if (v > 1.18f) return 1.18f;
    if (v < 1.0f) return 1.0f;
    return v;
}
extern "C" float SoftClampAimFov(float fov) {
    if (fov > 90.f) return 90.f;
    if (fov < 15.f) return 15.f;
    return fov;
}
extern "C" float SoftClampAimSmooth(float s) {
    if (s < 3.5f) return 3.5f;
    if (s > 12.f) return 12.f;
    return s;
}

#pragma mark - init

__attribute__((constructor))
static void init_soft_bypass(void) {
    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    usleep((useconds_t)(80000 + (rand() % 120000))); // 80–200ms load jitter
    scrub_tweak_names();

    // NEVER hook send/recv/exit — breaks game + easy detect
    struct rebinding rebs[] = {
        {"access", (void *)fake_access, (void **)&orig_access},
        {"ptrace", (void *)fake_ptrace, (void **)&orig_ptrace},
        {"sysctl", (void *)fake_sysctl, (void **)&orig_sysctl},
        {"getenv", (void *)fake_getenv, (void **)&orig_getenv},
        {"SSL_get_verify_result", (void *)fake_SSL_get_verify_result, (void **)&orig_SSL_get_verify_result},
    };
    rebind_symbols(rebs, sizeof(rebs) / sizeof(rebs[0]));
}
