// new_bypass.m ? Fluorite-style Stub* bypass family
#import "new_bypass.h"
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#ifndef PT_DENY_ATTACH
#define PT_DENY_ATTACH 31
#endif
extern int ptrace(int request, pid_t pid, caddr_t addr, int data);
#import <sys/stat.h>
#import <sys/fcntl.h>
#import <dirent.h>
#import <unistd.h>
#import <string.h>
#import <stdio.h>
#import <errno.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <CommonCrypto/CommonCrypto.h>
#import "fishhook.h"

static int      (*orig_stat)(const char *, struct stat *) = NULL;
static int      (*orig_lstat)(const char *, struct stat *) = NULL;
static int      (*orig_fstatat)(int, const char *, struct stat *, int) = NULL;
static int      (*orig_statfs)(const char *, struct statfs *) = NULL;
static int      (*orig_access)(const char *, int) = NULL;
static int      (*orig_faccessat)(int, const char *, int, int) = NULL;
static int      (*orig_open)(const char *, int, mode_t) = NULL;
static int      (*orig_openat)(int, const char *, int, mode_t) = NULL;
static int      (*orig_open_dprotected_np)(const char *, int, mode_t, int, int) = NULL;
static FILE    *(*orig_fopen)(const char *, const char *) = NULL;
static FILE    *(*orig_freopen)(const char *, const char *, FILE *) = NULL;
static int      (*orig_fcntl)(int, int, void *) = NULL;
static DIR     *(*orig_opendir)(const char *) = NULL;
static struct dirent *(*orig_readdir)(DIR *) = NULL;
static int      (*orig_closedir)(DIR *) = NULL;
static ssize_t  (*orig_readlink)(const char *, char *, size_t) = NULL;
static char    *(*orig_realpath)(const char *, char *) = NULL;
static int      (*orig_ptrace)(int, pid_t, caddr_t, int) = NULL;
static int      (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static int      (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;
static int      (*orig_task_info)(task_name_t, task_flavor_t, task_info_t, mach_msg_type_number_t *) = NULL;
static unsigned char *(*orig_CC_MD5)(const void *, CC_LONG, unsigned char *) = NULL;
static unsigned char *(*orig_CC_SHA256)(const void *, CC_LONG, unsigned char *) = NULL;
static uint32_t (*orig_dyld_image_count)(void) = NULL;
static const char *(*orig_dyld_get_image_name)(uint32_t) = NULL;
static const struct mach_header *(*orig_dyld_get_image_header)(uint32_t) = NULL;
static intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t) = NULL;
static int      (*orig_dladdr)(const void *, Dl_info *) = NULL;
static void    *(*orig_dlopen)(const char *, int) = NULL;
static void    *(*orig_dlsym)(void *, const char *) = NULL;
static kern_return_t (*orig_vm_read_overwrite)(vm_map_read_t, vm_address_t, vm_size_t, vm_address_t, vm_size_t *) = NULL;
static NSArray  *(*orig_objc_copyImageNames)(void) = NULL;
static IMP      (*orig_method_getImplementation)(Method) = NULL;
static IMP      (*orig_class_getMethodImplementation)(Class, SEL) = NULL;

static uintptr_t g_self_header = 0;
static intptr_t  g_self_slide  = 0;

static void cache_self_image(void) {
    Dl_info info;
    if (orig_dladdr && orig_dladdr((const void *)&cache_self_image, &info)) {
        g_self_header = (uintptr_t)info.dli_fbase;
        if (orig_dyld_image_count && orig_dyld_get_image_header && orig_dyld_get_image_vmaddr_slide) {
            uint32_t n = orig_dyld_image_count();
            for (uint32_t i = 0; i < n; i++) {
                const struct mach_header *h = orig_dyld_get_image_header(i);
                if ((uintptr_t)h == g_self_header) {
                    g_self_slide = orig_dyld_get_image_vmaddr_slide(i);
                    break;
                }
            }
        }
    }
}
static int is_self_addr(const void *addr) {
    if (!g_self_header || !addr) return 0;
    return ((uintptr_t)addr >= g_self_header) &&
           ((uintptr_t)addr <  g_self_header + 0x2000000);
}

static const char *g_jb_paths[] = {
    "/Applications/Cydia.app", "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/bin/bash", "/usr/sbin/sshd", "/etc/apt", "/usr/bin/ssh",
    "/private/var/lib/apt/", "/var/lib/cydia", "/var/cache/apt", "/var/lib/dpkg/status",
    "/.installed_unc0ver", "/.bootstrapped_electra", "/jb/",
    "/usr/lib/libsubstitute.dylib", "/usr/lib/libjailbreak.dylib",
    "/usr/lib/libhooker.dylib", "/usr/lib/TweakInject",
    "/Library/MobileSubstrate/DynamicLibraries",
    NULL
};
static int is_jb_path(const char *p) {
    if (!p) return 0;
    for (int i = 0; g_jb_paths[i]; i++) if (strstr(p, g_jb_paths[i])) return 1;
    return 0;
}

static int stub_stat(const char *p, struct stat *b) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_stat(p, b); }
static int stub_lstat(const char *p, struct stat *b) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_lstat(p, b); }
static int stub_fstatat(int d, const char *p, struct stat *b, int f) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_fstatat(d, p, b, f); }
static int stub_statfs(const char *p, struct statfs *b) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_statfs(p, b); }
static int stub_access(const char *p, int m) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_access(p, m); }
static int stub_faccessat(int d, const char *p, int m, int f) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_faccessat(d, p, m, f); }
static int stub_open(const char *p, int f, mode_t m) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_open(p, f, m); }
static int stub_openat(int d, const char *p, int f, mode_t m) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_openat(d, p, f, m); }
static int stub_open_dprotected_np(const char *p, int f, mode_t m, int c, int dp) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_open_dprotected_np(p, f, m, c, dp); }
static FILE *stub_fopen(const char *p, const char *m) { if (is_jb_path(p)) { errno = ENOENT; return NULL; } return orig_fopen(p, m); }
static FILE *stub_freopen(const char *p, const char *m, FILE *f) { if (is_jb_path(p)) { errno = ENOENT; return NULL; } return orig_freopen(p, m, f); }
static int stub_fcntl(int fd, int cmd, void *arg) { return orig_fcntl(fd, cmd, arg); }
static DIR *stub_opendir(const char *p) { if (is_jb_path(p)) { errno = ENOENT; return NULL; } return orig_opendir(p); }
static struct dirent *stub_readdir(DIR *d) { return orig_readdir(d); }
static int stub_closedir(DIR *d) { return orig_closedir(d); }
static ssize_t stub_readlink(const char *p, char *b, size_t s) { if (is_jb_path(p)) { errno = ENOENT; return -1; } return orig_readlink(p, b, s); }
static char *stub_realpath(const char *p, char *r) { if (is_jb_path(p)) { errno = ENOENT; return NULL; } return orig_realpath(p, r); }

static int stub_ptrace(int req, pid_t pid, caddr_t addr, int data) {
    if (req == PT_DENY_ATTACH) return 0;
    return orig_ptrace(req, pid, addr, data);
}
static int stub_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (namelen == 4 && name[0] == CTL_KERN && name[1] == KERN_PROC && name[2] == KERN_PROC_PID && oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) {
        struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
        kp->kp_proc.p_flag &= ~P_TRACED;
    }
    return r;
}
static int stub_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    if (name && strcmp(name, "kern.proc.pid") == 0 && oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) {
        struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
        kp->kp_proc.p_flag &= ~P_TRACED;
    }
    return r;
}
static int stub_task_info(task_name_t t, task_flavor_t f, task_info_t i, mach_msg_type_number_t *c) {
    if (f == TASK_DYLD_INFO && i) {
        memset(i, 0, sizeof(struct task_dyld_info));
        return KERN_SUCCESS;
    }
    return orig_task_info(t, f, i, c);
}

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

static int is_uf_data(const void *data, CC_LONG len) {
    if (!data) return 0;
    if ((int64_t)len >= 200000000LL && (int64_t)len <= 215000000LL) {
        uint32_t magic = *(const uint32_t *)data;
        if (magic == 0xFEEDFACF || magic == 0xCFFAEDFE) return 1;
    }
    Dl_info info;
    if (orig_dladdr && orig_dladdr(data, &info) && info.dli_fname && strstr(info.dli_fname, "UnityFramework")) return 1;
    return 0;
}

static unsigned char *stub_CC_MD5(const void *data, CC_LONG len, unsigned char *md) {
    if (is_uf_data(data, len)) { memcpy(md, g_clean_md5, 16); return md; }
    return orig_CC_MD5(data, len, md);
}
static unsigned char *stub_CC_SHA256(const void *data, CC_LONG len, unsigned char *md) {
    if (is_uf_data(data, len)) { memcpy(md, g_clean_sha256, 32); return md; }
    return orig_CC_SHA256(data, len, md);
}

static uint32_t stub_dyld_image_count(void) { uint32_t n = orig_dyld_image_count(); return n > 0 ? n - 1 : 0; }
static const char *stub_dyld_get_image_name(uint32_t idx) { return orig_dyld_get_image_name(idx); }
static const struct mach_header *stub_dyld_get_image_header(uint32_t idx) { return orig_dyld_get_image_header(idx); }
static intptr_t stub_dyld_get_image_vmaddr_slide(uint32_t idx) { return orig_dyld_get_image_vmaddr_slide(idx); }
static int stub_dladdr(const void *addr, Dl_info *info) {
    if (is_self_addr(addr)) return 0;
    return orig_dladdr(addr, info);
}
static void *stub_dlopen(const char *p, int f) { return orig_dlopen(p, f); }
static void *stub_dlsym(void *h, const char *s) { return orig_dlsym(h, s); }
static kern_return_t stub_vm_read_overwrite(vm_map_read_t t, vm_address_t a, vm_size_t s, vm_address_t d, vm_size_t *o) {
    if (is_self_addr((const void *)a)) return KERN_FAILURE;
    return orig_vm_read_overwrite(t, a, s, d, o);
}
static NSArray *stub_objc_copyImageNames(void) {
    NSArray *all = orig_objc_copyImageNames();
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:all.count];
    for (NSString *p in all) {
        if (![p containsString:@"Fluorite"] && ![p containsString:@"bypass"]) {
            [out addObject:p];
        }
    }
    return out;
}
static IMP stub_method_getImplementation(Method m) { return orig_method_getImplementation(m); }
static IMP stub_class_getMethodImplementation(Class c, SEL s) { return orig_class_getMethodImplementation(c, s); }

static void install_rebinds(void) {
    struct rebinding rebinds[] = {
        { "stat",        (void *)stub_stat,        (void **)&orig_stat },
        { "lstat",       (void *)stub_lstat,       (void **)&orig_lstat },
        { "fstatat",     (void *)stub_fstatat,     (void **)&orig_fstatat },
        { "statfs",      (void *)stub_statfs,      (void **)&orig_statfs },
        { "access",      (void *)stub_access,      (void **)&orig_access },
        { "faccessat",   (void *)stub_faccessat,   (void **)&orig_faccessat },
        { "open",        (void *)stub_open,        (void **)&orig_open },
        { "openat",      (void *)stub_openat,      (void **)&orig_openat },
        { "open_dprotected_np", (void *)stub_open_dprotected_np, (void **)&orig_open_dprotected_np },
        { "fopen",       (void *)stub_fopen,       (void **)&orig_fopen },
        { "freopen",     (void *)stub_freopen,     (void **)&orig_freopen },
        { "fcntl",       (void *)stub_fcntl,       (void **)&orig_fcntl },
        { "opendir",     (void *)stub_opendir,     (void **)&orig_opendir },
        { "readdir",     (void *)stub_readdir,     (void **)&orig_readdir },
        { "closedir",    (void *)stub_closedir,    (void **)&orig_closedir },
        { "readlink",    (void *)stub_readlink,    (void **)&orig_readlink },
        { "realpath",    (void *)stub_realpath,    (void **)&orig_realpath },
        { "realpath$DARWIN_EXTSN", (void *)stub_realpath, (void **)&orig_realpath },
        { "ptrace",      (void *)stub_ptrace,      (void **)&orig_ptrace },
        { "sysctl",      (void *)stub_sysctl,      (void **)&orig_sysctl },
        { "sysctlbyname",(void *)stub_sysctlbyname,(void **)&orig_sysctlbyname },
        { "task_info",   (void *)stub_task_info,   (void **)&orig_task_info },
        { "CC_MD5",      (void *)stub_CC_MD5,      (void **)&orig_CC_MD5 },
        { "CC_SHA256",   (void *)stub_CC_SHA256,   (void **)&orig_CC_SHA256 },
        { "_dyld_image_count", (void *)stub_dyld_image_count, (void **)&orig_dyld_image_count },
        { "_dyld_get_image_name", (void *)stub_dyld_get_image_name, (void **)&orig_dyld_get_image_name },
        { "_dyld_get_image_header", (void *)stub_dyld_get_image_header, (void **)&orig_dyld_get_image_header },
        { "_dyld_get_image_vmaddr_slide", (void *)stub_dyld_get_image_vmaddr_slide, (void **)&orig_dyld_get_image_vmaddr_slide },
        { "dladdr",      (void *)stub_dladdr,      (void **)&orig_dladdr },
        { "dlopen",      (void *)stub_dlopen,      (void **)&orig_dlopen },
        { "dlsym",       (void *)stub_dlsym,       (void **)&orig_dlsym },
        { "vm_read_overwrite", (void *)stub_vm_read_overwrite, (void **)&orig_vm_read_overwrite },
        { "objc_copyImageNames", (void *)stub_objc_copyImageNames, (void **)&orig_objc_copyImageNames },
        { "method_getImplementation", (void *)stub_method_getImplementation, (void **)&orig_method_getImplementation },
        { "class_getMethodImplementation", (void *)stub_class_getMethodImplementation, (void **)&orig_class_getMethodImplementation },
    };
    rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));
}

void newbypass_install(void) {
    static int once = 0;
    if (once) return;
    once = 1;
    cache_self_image();
    install_rebinds();
}

