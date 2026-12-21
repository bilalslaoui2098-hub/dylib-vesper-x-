// new_bypass.m — Fluorite-style Stub* bypass family (hardened)
#import "new_bypass.h"
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#import <sys/stat.h>
#import <sys/fcntl.h>
#import <sys/mount.h>
#import <dirent.h>
#import <unistd.h>
#import <string.h>
#import <stdio.h>
#import <stdint.h>
#import <errno.h>
#import <strings.h>
#import <sys/syscall.h>
#import <dlfcn.h>
#import <pthread.h>
#import <stdarg.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <CommonCrypto/CommonCrypto.h>
#import "fishhook.h"

#ifndef PT_DENY_ATTACH
#define PT_DENY_ATTACH 31
#endif
#ifndef ENOATTR
#define ENOATTR 93
#endif
extern int ptrace(int request, pid_t pid, caddr_t addr, int data);

// ---------- original function pointers (fishhook fills these) ----------
static int      (*orig_stat)(const char *, struct stat *) = NULL;
static int      (*orig_lstat)(const char *, struct stat *) = NULL;
static int      (*orig_fstat)(int, struct stat *) = NULL;
static int      (*orig_fstatat)(int, const char *, struct stat *, int) = NULL;
static int      (*orig_stat64)(const char *, void *) = NULL;
static int      (*orig_lstat64)(const char *, void *) = NULL;
static int      (*orig_fstatat64)(int, const char *, void *, int) = NULL;
static int      (*orig_statfs)(const char *, struct statfs *) = NULL;
static int      (*orig_access)(const char *, int) = NULL;
static int      (*orig_faccessat)(int, const char *, int, int) = NULL;
static int      (*orig_open)(const char *, int, mode_t) = NULL;
static int      (*orig_openat)(int, const char *, int, mode_t) = NULL;
static int      (*orig_open_dprotected_np)(const char *, int, mode_t, int, int) = NULL;
static FILE    *(*orig_fopen)(const char *, const char *) = NULL;
static int      (*orig_fclose)(FILE *) = NULL;
static int      (*orig_close)(int) = NULL;
static long     (*orig_syscall)(long, ...) = NULL;
static char    *(*orig_getenv)(const char *) = NULL;
static FILE    *(*orig_freopen)(const char *, const char *, FILE *) = NULL;
static int      (*orig_fcntl)(int, int, void *) = NULL;
static DIR     *(*orig_opendir)(const char *) = NULL;
static struct dirent *(*orig_readdir)(DIR *) = NULL;
static int      (*orig_closedir)(DIR *) = NULL;
static ssize_t  (*orig_readlink)(const char *, char *, size_t) = NULL;
static char    *(*orig_realpath)(const char *, char *) = NULL;
static int      (*orig_getattrlist)(const char *, void *, void *, size_t, unsigned long) = NULL;
static ssize_t  (*orig_getxattr)(const char *, const char *, void *, size_t, uint32_t, int) = NULL;
static ssize_t  (*orig_listxattr)(const char *, char *, size_t, int) = NULL;
static int      (*orig_ptrace)(int, pid_t, caddr_t, int) = NULL;
static int      (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static int      (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;
static int      (*orig_task_info)(task_name_t, task_flavor_t, task_info_t, mach_msg_type_number_t *) = NULL;
static pid_t    (*orig_getppid)(void) = NULL;
static pid_t    (*orig_fork)(void) = NULL;
static unsigned char *(*orig_CC_MD5)(const void *, CC_LONG, unsigned char *) = NULL;
static unsigned char *(*orig_CC_SHA256)(const void *, CC_LONG, unsigned char *) = NULL;
static uint32_t (*orig_dyld_image_count)(void) = NULL;
static const char *(*orig_dyld_get_image_name)(uint32_t) = NULL;
static const struct mach_header *(*orig_dyld_get_image_header)(uint32_t) = NULL;
static intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t) = NULL;
static int      (*orig_dladdr)(const void *, Dl_info *) = NULL;
static void    *(*orig_dlopen)(const char *, int) = NULL;
static void    *(*orig_dlsym)(void *, const char *) = NULL;
static void     (*orig_dyld_register_add)(void (*)(const struct mach_header *, intptr_t)) = NULL;
static void     (*orig_dyld_register_remove)(void (*)(const struct mach_header *, intptr_t)) = NULL;
static kern_return_t (*orig_vm_read_overwrite)(vm_map_read_t, vm_address_t, vm_size_t, vm_address_t, vm_size_t *) = NULL;
static kern_return_t (*orig_mach_vm_read_overwrite)(vm_map_read_t, uint64_t, uint64_t, uint64_t, uint64_t *) = NULL;
static kern_return_t (*orig_vm_read)(vm_map_t, vm_address_t, vm_size_t, vm_offset_t *, mach_msg_type_number_t *) = NULL;
static const char **(*orig_objc_copyImageNames)(uint32_t *) = NULL;
static IMP      (*orig_method_getImplementation)(Method) = NULL;
static IMP      (*orig_class_getMethodImplementation)(Class, SEL) = NULL;

// ---------- self image tracking ----------
static const struct mach_header *g_self_header = NULL;
static uintptr_t g_self_min = 0;
static uintptr_t g_self_max = 0;
static char g_self_path[1024] = {0};

static void cache_self_image(void) {
    if (g_self_header) return;
    Dl_info info;
    if (!dladdr((const void *)&cache_self_image, &info) || !info.dli_fbase) return;
    g_self_header = (const struct mach_header *)info.dli_fbase;
    if (info.dli_fname) {
        strncpy(g_self_path, info.dli_fname, sizeof(g_self_path) - 1);
        g_self_path[sizeof(g_self_path) - 1] = '\0';
    }

    const struct mach_header_64 *mh = (const struct mach_header_64 *)g_self_header;
    if (mh->magic != MH_MAGIC_64) {
        g_self_min = (uintptr_t)g_self_header;
        g_self_max = g_self_min + 0x1000000;
        return;
    }

    const struct load_command *lc = (const struct load_command *)(mh + 1);
    uintptr_t text_vmaddr = 0;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmdsize == 0) break;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__TEXT") == 0) { text_vmaddr = (uintptr_t)seg->vmaddr; break; }
        }
        lc = (const struct load_command *)((uintptr_t)lc + lc->cmdsize);
    }
    intptr_t slide = (intptr_t)((uintptr_t)g_self_header - text_vmaddr);

    uintptr_t lo = (uintptr_t)-1, hi = 0;
    lc = (const struct load_command *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmdsize == 0) break;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            uintptr_t s = (uintptr_t)slide + (uintptr_t)seg->vmaddr;
            uintptr_t e = s + (uintptr_t)seg->vmsize;
            if (s < lo) lo = s;
            if (e > hi) hi = e;
        }
        lc = (const struct load_command *)((uintptr_t)lc + lc->cmdsize);
    }
    if (hi > lo) { g_self_min = lo; g_self_max = hi; }
}

static int is_self_addr(const void *addr) {
    uintptr_t a = (uintptr_t)addr;
    if (!g_self_header || !addr) return 0;
    return a >= g_self_min && a < g_self_max;
}

static uint32_t real_index_for_visible(uint32_t vis) {
    if (!orig_dyld_image_count || !orig_dyld_get_image_header) return vis;
    uint32_t n = orig_dyld_image_count();
    uint32_t out = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (g_self_header && orig_dyld_get_image_header(i) == g_self_header) continue;
        if (out == vis) return i;
        out++;
    }
    return UINT32_MAX;
}

static int self_is_loaded(void) {
    if (!g_self_header || !orig_dyld_image_count || !orig_dyld_get_image_header) return 0;
    uint32_t n = orig_dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        if (orig_dyld_get_image_header(i) == g_self_header) return 1;
    }
    return 0;
}

// ---------- jailbreak paths ----------
static const char *g_jb_paths[] = {
    "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
    "/Applications/Installer.app", "/Applications/Filza.app",
    "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/Library/MobileSubstrate/DynamicLibraries",
    "/Library/Frameworks/CydiaSubstrate.framework",
    "/bin/bash", "/bin/sh", "/usr/sbin/sshd", "/etc/apt", "/etc/ssh",
    "/usr/bin/ssh", "/usr/libexec/sshd-keygen-wrapper",
    "/private/var/lib/apt/", "/var/lib/cydia", "/var/cache/apt", "/var/lib/dpkg",
    "/private/var/lib/dpkg", "/var/lib/dpkg/status",
    "/.installed_unc0ver", "/.bootstrapped_electra", "/jb/", "/var/jb",
    "/usr/lib/libsubstitute.dylib", "/usr/lib/libjailbreak.dylib",
    "/usr/lib/libhooker.dylib", "/usr/lib/libellekit.dylib",
    "/usr/lib/libsubstrate.dylib", "/usr/lib/TweakInject", "/usr/lib/TweakLoader.dylib",
    "/usr/libexec/ellekit", "/private/var/mobile/Library/Sileo",
    "/var/mobile/Library/Sileo", "/private/var/mobile/Library/Zebra",
    "/var/mobile/Library/Zebra",
    NULL
};

static int is_jb_path(const char *p) {
    if (!p) return 0;
    for (int i = 0; g_jb_paths[i]; i++) {
        if (strstr(p, g_jb_paths[i])) return 1;
    }
    return 0;
}

static int is_hidden_dirent(const char *n) {
    if (!n) return 0;
    static const char *bad[] = {
        "Cydia", "Sileo", "Zebra", "Installer", "Filza",
        "substrate", "Substrate", "substitute", "ellekit",
        "TweakInject", "TweakLoader", "libhooker", "dpkg", "apt", "cydia",
        ".installed_unc0ver", ".bootstrapped_electra", NULL
    };
    for (int i = 0; bad[i]; i++) {
        if (strcmp(n, bad[i]) == 0) return 1;
    }
    return 0;
}

// ---------- filesystem stubs ----------
// Every stub is NULL-safe: if the real function was not resolved, fail
// cleanly instead of jumping to NULL.
static int stub_stat(const char *p, struct stat *b) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_stat ? orig_stat(p, b) : -1; }
static int stub_lstat(const char *p, struct stat *b) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_lstat ? orig_lstat(p, b) : -1; }
static int stub_fstat(int fd, struct stat *b) { return orig_fstat ? orig_fstat(fd, b) : -1; }
static int stub_close(int fd) { return orig_close ? orig_close(fd) : 0; }
static int stub_fclose(FILE *f) { return orig_fclose ? orig_fclose(f) : 0; }
static int stub_fstatat(int d, const char *p, struct stat *b, int f) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_fstatat ? orig_fstatat(d, p, b, f) : -1; }
static int stub_stat64(const char *p, void *b) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_stat64 ? orig_stat64(p, b) : -1; }
static int stub_lstat64(const char *p, void *b) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_lstat64 ? orig_lstat64(p, b) : -1; }
static int stub_fstatat64(int d, const char *p, void *b, int f) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_fstatat64 ? orig_fstatat64(d, p, b, f) : -1; }
static int stub_statfs(const char *p, struct statfs *b) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_statfs ? orig_statfs(p, b) : -1; }
static int stub_access(const char *p, int m) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_access ? orig_access(p, m) : -1; }
static int stub_faccessat(int d, const char *p, int m, int f) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_faccessat ? orig_faccessat(d, p, m, f) : -1; }
static int stub_open(const char *p, int f, mode_t m) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_open ? orig_open(p, f, m) : -1; }
static int stub_openat(int d, const char *p, int f, mode_t m) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_openat ? orig_openat(d, p, f, m) : -1; }
static int stub_open_dprotected_np(const char *p, int f, mode_t m, int c, int dp) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_open_dprotected_np ? orig_open_dprotected_np(p, f, m, c, dp) : -1; }
static FILE *stub_fopen(const char *p, const char *m) { if (is_jb_path(p)) { errno = ENOENT; return NULL; } return orig_fopen ? orig_fopen(p, m) : NULL; }
static FILE *stub_freopen(const char *p, const char *m, FILE *f) { if (is_jb_path(p)) { errno = ENOENT; return NULL; } return orig_freopen ? orig_freopen(p, m, f) : NULL; }
static int stub_fcntl(int fd, int cmd, void *arg) { return orig_fcntl ? orig_fcntl(fd, cmd, arg) : -1; }
static DIR *stub_opendir(const char *p) { if (is_jb_path(p)) { errno = ENOENT; return NULL; } return orig_opendir ? orig_opendir(p) : NULL; }
static struct dirent *stub_readdir(DIR *d) {
    if (!orig_readdir) return NULL;
    struct dirent *e;
    while ((e = orig_readdir(d)) != NULL) {
        if (!is_hidden_dirent(e->d_name)) return e;
    }
    return NULL;
}
static int stub_closedir(DIR *d) { return orig_closedir ? orig_closedir(d) : 0; }
static ssize_t stub_readlink(const char *p, char *b, size_t s) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_readlink ? orig_readlink(p, b, s) : -1; }
static char *stub_realpath(const char *p, char *r) { if (is_jb_path(p)) { errno = ENOENT; return NULL; } return orig_realpath ? orig_realpath(p, r) : NULL; }
static int stub_getattrlist(const char *p, void *al, void *attr, size_t sz, unsigned long opts) {
    if (is_jb_path(p)) { errno = ENOENT; return -1; }
    return orig_getattrlist ? orig_getattrlist(p, al, attr, sz, opts) : -1;
}
static ssize_t stub_getxattr(const char *p, const char *n, void *v, size_t sz, uint32_t pos, int opts) {
    if (is_jb_path(p)) { errno = ENOATTR; return -1; }
    return orig_getxattr ? orig_getxattr(p, n, v, sz, pos, opts) : -1;
}
static ssize_t stub_listxattr(const char *p, char *b, size_t sz, int opts) {
    if (is_jb_path(p)) { errno = ENOATTR; return -1; }
    return orig_listxattr ? orig_listxattr(p, b, sz, opts) : -1;
}

// ---------- anti-debug stubs ----------
static int stub_ptrace(int req, pid_t pid, caddr_t addr, int data) {
    if (req == PT_DENY_ATTACH) return 0;
    return orig_ptrace ? orig_ptrace(req, pid, addr, data) : -1;
}

static void strip_traced(void *oldp, size_t *oldlenp) {
    if (!oldp || !oldlenp) return;
    size_t n = *oldlenp / sizeof(struct kinfo_proc);
    struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
    for (size_t i = 0; i < n; i++) kp[i].kp_proc.p_flag &= ~P_TRACED;
}

static int stub_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (!orig_sysctl) { errno = ENOSYS; return -1; }
    int r = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (r == 0 && name && namelen >= 3 && name[0] == CTL_KERN && name[1] == KERN_PROC) {
        if (name[2] == KERN_PROC_PID || name[2] == KERN_PROC_ALL) {
            strip_traced(oldp, oldlenp);
        }
    }
    return r;
}

static int stub_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (!orig_sysctlbyname) { errno = ENOSYS; return -1; }
    int r = orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    if (r == 0 && name && strncmp(name, "kern.proc", 9) == 0) {
        strip_traced(oldp, oldlenp);
    }
    return r;
}

static int stub_task_info(task_name_t t, task_flavor_t f, task_info_t i, mach_msg_type_number_t *c) {
    if (f == TASK_DYLD_INFO && i) {
        size_t cap = c ? (size_t)*c * sizeof(integer_t) : 0;
        size_t n = sizeof(struct task_dyld_info);
        if (cap < n) n = cap;
        if (n) memset(i, 0, n);
        if (c) *c = (mach_msg_type_number_t)(sizeof(struct task_dyld_info) / sizeof(integer_t));
        return KERN_SUCCESS;
    }
    return orig_task_info ? orig_task_info(t, f, i, c) : KERN_FAILURE;
}

// Hide jailbreak / hook related variables from getenv.
static char *stub_getenv(const char *name) {
    if (name) {
        if (strncmp(name, "DYLD_", 5) == 0) return NULL;
        if (strstr(name, "JAIL") || strstr(name, "Jail") || strstr(name, "SUBSTRATE") ||
            strstr(name, "SUBSTITUTE") || strstr(name, "ELLEKIT") || strstr(name, "FRIDA") ||
            strstr(name, "JB_") || strcasecmp(name, "jbroot") == 0 || strcasecmp(name, "jbrand") == 0) return NULL;
    }
    return orig_getenv ? orig_getenv(name) : NULL;
}

// Intercept direct syscall() calls (ptrace deny-attach, traced flag).
static long stub_syscall(long number, ...) {
    va_list ap;
    va_start(ap, number);
    long a1 = va_arg(ap, long), a2 = va_arg(ap, long), a3 = va_arg(ap, long), a4 = va_arg(ap, long);
    long a5 = va_arg(ap, long), a6 = va_arg(ap, long), a7 = va_arg(ap, long), a8 = va_arg(ap, long);
    va_end(ap);
#ifdef SYS_ptrace
    if (number == SYS_ptrace && a1 == PT_DENY_ATTACH) return 0;
#endif
    return orig_syscall ? orig_syscall(number, a1, a2, a3, a4, a5, a6, a7, a8) : -1;
}

static pid_t stub_getppid(void) { return 1; }
static pid_t stub_fork(void) { errno = EPERM; return -1; }

// ---------- hash spoof ----------
// clean hash values for UnityFramework (from fluorite.zip)
static const uint8_t g_clean_md5[16] = {
    0xDB, 0x0C, 0xD0, 0x3F, 0x40, 0x76, 0xA7, 0x6A,
    0x35, 0xBA, 0x57, 0xF0, 0xBA, 0x42, 0x2A, 0x4C
};
static const uint8_t g_clean_sha256[32] = {
    0x3B, 0x7A, 0xDE, 0x04, 0x34, 0x69, 0xF8, 0xD3,
    0xD9, 0x23, 0x75, 0x15, 0x77, 0x08, 0x2B, 0xBB,
    0x6E, 0x06, 0x5A, 0xD2, 0x05, 0xED, 0x53, 0x09,
    0xA4, 0x53, 0x49, 0x8E, 0xE0, 0x6F, 0xD7, 0xB8
};

// Only spoof hashes of the whole UnityFramework image, not small buffers
// that happen to live in the image.
static int is_uf_data(const void *data, CC_LONG len) {
    if (!data) return 0;
    if ((int64_t)len < 100000000LL || (int64_t)len > 260000000LL) return 0;
    uint32_t magic = 0;
    memcpy(&magic, data, sizeof(magic));
    if (magic == 0xFEEDFACF || magic == 0xCFFAEDFE) return 1;
    Dl_info info;
    if (dladdr(data, &info) && info.dli_fname && strstr(info.dli_fname, "UnityFramework")) return 1;
    return 0;
}

static unsigned char *stub_CC_MD5(const void *data, CC_LONG len, unsigned char *md) {
    if (is_uf_data(data, len)) { memcpy(md, g_clean_md5, 16); return md; }
    return orig_CC_MD5 ? orig_CC_MD5(data, len, md) : md;
}
static unsigned char *stub_CC_SHA256(const void *data, CC_LONG len, unsigned char *md) {
    if (is_uf_data(data, len)) { memcpy(md, g_clean_sha256, 32); return md; }
    return orig_CC_SHA256 ? orig_CC_SHA256(data, len, md) : md;
}

// ---------- dyld / module hiding ----------
static uint32_t stub_dyld_image_count(void) {
    if (!orig_dyld_image_count) return 0;
    uint32_t n = orig_dyld_image_count();
    if (n > 0 && self_is_loaded()) return n - 1;
    return n;
}
static const char *stub_dyld_get_image_name(uint32_t idx) {
    if (!orig_dyld_get_image_name) return NULL;
    uint32_t r = real_index_for_visible(idx);
    return (r == UINT32_MAX) ? NULL : orig_dyld_get_image_name(r);
}
static const struct mach_header *stub_dyld_get_image_header(uint32_t idx) {
    if (!orig_dyld_get_image_header) return NULL;
    uint32_t r = real_index_for_visible(idx);
    return (r == UINT32_MAX) ? NULL : orig_dyld_get_image_header(r);
}
static intptr_t stub_dyld_get_image_vmaddr_slide(uint32_t idx) {
    if (!orig_dyld_get_image_vmaddr_slide) return 0;
    uint32_t r = real_index_for_visible(idx);
    return (r == UINT32_MAX) ? 0 : orig_dyld_get_image_vmaddr_slide(r);
}
static int stub_dladdr(const void *addr, Dl_info *info) {
    if (is_self_addr(addr)) return 0;
    return orig_dladdr ? orig_dladdr(addr, info) : 0;
}

static int is_hidden_name(const char *p) {
    if (!p) return 0;
    if (g_self_path[0] && strcmp(p, g_self_path) == 0) return 1;
    return strstr(p, "bypass") || strstr(p, "Bypass") || strstr(p, "Fluorite") ||
           strstr(p, "vesper") || strstr(p, "MSHook") || strstr(p, "Dobby") ||
           strstr(p, "SubHook") || strstr(p, "Substitute") || strstr(p, "ellekit") ||
           strstr(p, "libhooker") || strstr(p, "substrate") || strstr(p, "libsubstrate");
}

// Same hiding as Fluorite: block dlsym/dlopen lookups of hook libraries.
static void *stub_dlopen(const char *p, int f) {
    if (is_hidden_name(p)) { errno = ENOENT; return NULL; }
    return orig_dlopen ? orig_dlopen(p, f) : NULL;
}
static void *stub_dlsym(void *h, const char *s) {
    if (s && (strstr(s, "MSHook") || strstr(s, "Dobby") || strstr(s, "SubHook") ||
              strstr(s, "Substitute") || strstr(s, "bypass") || strstr(s, "Bypass") ||
              strstr(s, "Fluorite") || strstr(s, "vesper"))) return NULL;
    return orig_dlsym ? orig_dlsym(h, s) : NULL;
}
static void stub_dyld_register_add(void (*cb)(const struct mach_header *, intptr_t)) {
    if (orig_dyld_register_add) orig_dyld_register_add(cb);
}
static void stub_dyld_register_remove(void (*cb)(const struct mach_header *, intptr_t)) {
    if (orig_dyld_register_remove) orig_dyld_register_remove(cb);
}

static kern_return_t stub_vm_read_overwrite(vm_map_read_t t, vm_address_t a, vm_size_t s, vm_address_t d, vm_size_t *o) {
    if (is_self_addr((const void *)a)) return KERN_FAILURE;
    return orig_vm_read_overwrite ? orig_vm_read_overwrite(t, a, s, d, o) : KERN_FAILURE;
}
static kern_return_t stub_mach_vm_read_overwrite(vm_map_read_t t, uint64_t a, uint64_t s, uint64_t d, uint64_t *o) {
    if (is_self_addr((const void *)(uintptr_t)a)) return KERN_FAILURE;
    return orig_mach_vm_read_overwrite ? orig_mach_vm_read_overwrite(t, a, s, d, o) : KERN_FAILURE;
}
static kern_return_t stub_vm_read(vm_map_t t, vm_address_t a, vm_size_t s, vm_offset_t *d, mach_msg_type_number_t *c) {
    if (is_self_addr((const void *)a)) return KERN_FAILURE;
    return orig_vm_read ? orig_vm_read(t, a, s, d, c) : KERN_FAILURE;
}

static IMP stub_method_getImplementation(Method m) {
    return orig_method_getImplementation ? orig_method_getImplementation(m) : NULL;
}
static IMP stub_class_getMethodImplementation(Class c, SEL s) {
    return orig_class_getMethodImplementation ? orig_class_getMethodImplementation(c, s) : NULL;
}

static const char **stub_objc_copyImageNames(uint32_t *outCount) {
    if (!orig_objc_copyImageNames) { if (outCount) *outCount = 0; return NULL; }
    uint32_t n = 0;
    const char **all = orig_objc_copyImageNames(&n);
    if (!all) { if (outCount) *outCount = 0; return NULL; }
    const char **out = (const char **)calloc(n ? n : 1, sizeof(char *));
    if (!out) { if (outCount) *outCount = 0; return all; }
    uint32_t m = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (!all[i] || is_hidden_name(all[i])) continue;
        out[m++] = all[i];
    }
    free((void *)all);
    if (outCount) *outCount = m;
    return out;
}



// ---------- install / re-install ----------
static pthread_mutex_t g_install_lock = PTHREAD_MUTEX_INITIALIZER;

static void install_rebinds(void) {
    struct rebinding rebinds[] = {
        { "stat",        (void *)stub_stat,        (void **)&orig_stat },
        { "lstat",       (void *)stub_lstat,       (void **)&orig_lstat },
        { "fstat",       (void *)stub_fstat,       (void **)&orig_fstat },
        { "close",       (void *)stub_close,       (void **)&orig_close },
        { "fclose",      (void *)stub_fclose,      (void **)&orig_fclose },
        { "getenv",      (void *)stub_getenv,      (void **)&orig_getenv },
        { "syscall",     (void *)stub_syscall,     (void **)&orig_syscall },
        { "fstatat",     (void *)stub_fstatat,     (void **)&orig_fstatat },
        { "stat64",      (void *)stub_stat64,      (void **)&orig_stat64 },
        { "lstat64",     (void *)stub_lstat64,     (void **)&orig_lstat64 },
        { "fstatat64",   (void *)stub_fstatat64,   (void **)&orig_fstatat64 },
        { "statfs",      (void *)stub_statfs,      (void **)&orig_statfs },
        { "access",      (void *)stub_access,      (void **)&orig_access },
        { "faccessat",   (void *)stub_faccessat,   (void **)&orig_faccessat },
        { "open",        (void *)stub_open,        (void **)&orig_open },
        { "openat",      (void *)stub_openat,      (void **)&orig_openat },
        { "fopen",       (void *)stub_fopen,       (void **)&orig_fopen },
        { "freopen",     (void *)stub_freopen,     (void **)&orig_freopen },
        { "fcntl",       (void *)stub_fcntl,       (void **)&orig_fcntl },
        { "opendir",     (void *)stub_opendir,     (void **)&orig_opendir },
        { "readdir",     (void *)stub_readdir,     (void **)&orig_readdir },
        { "closedir",    (void *)stub_closedir,    (void **)&orig_closedir },
        { "readlink",    (void *)stub_readlink,    (void **)&orig_readlink },
        { "realpath",    (void *)stub_realpath,    (void **)&orig_realpath },
        { "realpath$DARWIN_EXTSN", (void *)stub_realpath, (void **)&orig_realpath },
        { "getattrlist", (void *)stub_getattrlist, (void **)&orig_getattrlist },
        { "getxattr",    (void *)stub_getxattr,    (void **)&orig_getxattr },
        { "listxattr",   (void *)stub_listxattr,   (void **)&orig_listxattr },
        { "ptrace",      (void *)stub_ptrace,      (void **)&orig_ptrace },
        { "sysctl",      (void *)stub_sysctl,      (void **)&orig_sysctl },
        { "__sysctl",    (void *)stub_sysctl,      (void **)&orig_sysctl },
        { "sysctlbyname",(void *)stub_sysctlbyname,(void **)&orig_sysctlbyname },
        { "open_dprotected_np", (void *)stub_open_dprotected_np, (void **)&orig_open_dprotected_np },
        { "task_info",   (void *)stub_task_info,   (void **)&orig_task_info },
        { "getppid",     (void *)stub_getppid,     (void **)&orig_getppid },
        { "fork",        (void *)stub_fork,        (void **)&orig_fork },
        { "CC_MD5",      (void *)stub_CC_MD5,      (void **)&orig_CC_MD5 },
        { "CC_SHA256",   (void *)stub_CC_SHA256,   (void **)&orig_CC_SHA256 },
        { "_dyld_image_count", (void *)stub_dyld_image_count, (void **)&orig_dyld_image_count },
        { "_dyld_get_image_name", (void *)stub_dyld_get_image_name, (void **)&orig_dyld_get_image_name },
        { "_dyld_get_image_header", (void *)stub_dyld_get_image_header, (void **)&orig_dyld_get_image_header },
        { "_dyld_get_image_vmaddr_slide", (void *)stub_dyld_get_image_vmaddr_slide, (void **)&orig_dyld_get_image_vmaddr_slide },
        { "dladdr",      (void *)stub_dladdr,      (void **)&orig_dladdr },
        { "dlopen",      (void *)stub_dlopen,      (void **)&orig_dlopen },
        { "dlsym",       (void *)stub_dlsym,       (void **)&orig_dlsym },
        { "_dyld_register_func_for_add_image", (void *)stub_dyld_register_add, (void **)&orig_dyld_register_add },
        { "_dyld_register_func_for_remove_image", (void *)stub_dyld_register_remove, (void **)&orig_dyld_register_remove },
        { "method_getImplementation", (void *)stub_method_getImplementation, (void **)&orig_method_getImplementation },
        { "class_getMethodImplementation", (void *)stub_class_getMethodImplementation, (void **)&orig_class_getMethodImplementation },
        { "vm_read_overwrite", (void *)stub_vm_read_overwrite, (void **)&orig_vm_read_overwrite },
        { "mach_vm_read_overwrite", (void *)stub_mach_vm_read_overwrite, (void **)&orig_mach_vm_read_overwrite },
        { "vm_read",     (void *)stub_vm_read,     (void **)&orig_vm_read },
        { "objc_copyImageNames", (void *)stub_objc_copyImageNames, (void **)&orig_objc_copyImageNames },
    };
    pthread_mutex_lock(&g_install_lock);
    // Resolve the real functions from libsystem first so a stub can never
    // call through a NULL (or wrong) saved pointer.
    for (size_t i = 0; i < sizeof(rebinds) / sizeof(rebinds[0]); i++) {
        if (rebinds[i].replaced && !*rebinds[i].replaced) {
            void *sym = dlsym(RTLD_DEFAULT, rebinds[i].name);
            if (!sym && rebinds[i].name[0] == '_') sym = dlsym(RTLD_DEFAULT, rebinds[i].name + 1);
            if (sym && sym != rebinds[i].replacement) *rebinds[i].replaced = sym;
        }
    }
    rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));
    pthread_mutex_unlock(&g_install_lock);
}

// UnityFramework is loaded with dlopen after this dylib's constructor runs.
// Poll from a background thread (safer than rebinding inside dyld's
// image-added callback, which runs with the dyld lock held).
static void *rebind_retry_thread(void *arg) {
    (void)arg;
    // Wait for UnityFramework to be mapped, then give its initializers time to
    // finish before we patch its imports (patching during dyld init can crash).
    for (int i = 0; i < 150; i++) {
        usleep(100 * 1000);
        cache_self_image();
        uint32_t n = _dyld_image_count();
        int found = 0;
        for (uint32_t j = 0; j < n; j++) {
            const char *nm = _dyld_get_image_name(j);
            if (nm && strstr(nm, "UnityFramework")) { found = 1; break; }
        }
        if (found) {
            usleep(500 * 1000);
            install_rebinds();
            return NULL;
        }
    }
    return NULL;
}

void newbypass_install(void) {
    static int once = 0;
    if (once) return;
    once = 1;
    cache_self_image();
    install_rebinds();
    pthread_t th;
    if (pthread_create(&th, NULL, rebind_retry_thread, NULL) == 0) {
        pthread_detach(th);
    }
}
