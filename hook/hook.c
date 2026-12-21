#import "hook.h"
#ifdef __APPLE__
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/nlist.h>
#import <libkern/OSCacheControl.h>
#endif
#import <stdlib.h>
#import <string.h>
#import <sys/mman.h>
#import <errno.h>

// Path redirection helpers kept for the legacy helpers below.
char g_bundle_path[1024] = {0};
char g_clean_prefix[1024] = {0};

bool redirect_to_clean_c(const char *path, char *out, size_t outlen) {
    if (!g_bundle_path[0] || !g_clean_prefix[0] || !path) return false;
    const char *hit = strstr(path, g_bundle_path);
    if (!hit) return false;
    size_t prefix_len = (size_t)(hit - path);
    size_t rest_len = strlen(hit + strlen(g_bundle_path));
    if (prefix_len + strlen(g_clean_prefix) + rest_len + 1 >= outlen) return false;
    memcpy(out, path, prefix_len);
    strcpy(out + prefix_len, g_clean_prefix);
    strcat(out, hit + strlen(g_bundle_path));
    return true;
}

bool is_game_bundle_path(const char *p) {
    if (!p || !g_bundle_path[0]) return false;
    return strstr(p, g_bundle_path) && !strstr(p, "vesper/");
}

bool is_suspicious(const char *p) {
    if (!p) return false;
    return strstr(p, "vesper") || strstr(p, "bypass") ||
           strstr(p, "FreeFireCheat") || strstr(p, ".bypass.tmp");
}

bool is_ufw_path(const char *p) {
    if (!p) return false;
    return strstr(p, "UnityFramework.framework/UnityFramework") && !strstr(p, "vesper/");
}

static hook_t hooks[MAX_HOOKS];
static int hook_count = 0;
static bool hook_ready = false;

static bool rmem(uintptr_t addr, void *buf, size_t size) {
#ifdef __APPLE__
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)addr, size, FALSE, VM_PROT_READ | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) return false;
#endif
    memcpy(buf, (void *)addr, size);
    return true;
}

static bool wmem(uintptr_t addr, const void *buf, size_t size) {
#ifdef __APPLE__
    mach_port_t self = mach_task_self();
    kern_return_t kr = vm_protect(self, (vm_address_t)addr, size, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) return false;
    memcpy((void *)addr, buf, size);
    vm_protect(self, (vm_address_t)addr, size, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
#ifdef __arm64__
    sys_icache_invalidate((void *)addr, size);
#endif
#else
    memcpy((void *)addr, buf, size);
#endif
    return true;
}

bool hook_init(void) {
    if (!hook_ready) {
        hook_count = 0;
        hook_ready = true;
    }
    return true;
}

bool hook(void *address[], void *function[], int count) {
    if (!hook_ready) hook_init();
    if (!address || !function || count <= 0 || count > MAX_HOOKS) return false;

    for (int i = 0; i < count; i++) {
        uintptr_t addr = (uintptr_t)address[i];
        uintptr_t func = (uintptr_t)function[i];
        if (!addr || !func || hook_count >= MAX_HOOKS) return false;

        // Never hook the same address twice (loadView can run again).
        bool already = false;
        for (int k = 0; k < hook_count; k++) {
            if (hooks[k].address == addr) { already = true; break; }
        }
        if (already) continue;

        if (!rmem(addr, hooks[hook_count].original_bytes, 16)) return false;
        hooks[hook_count].original_size = 16;
        hooks[hook_count].address = addr;
        hooks[hook_count].function = func;
        hooks[hook_count].is_hooked = false;

#if defined(__arm64__) || defined(__aarch64__)
        // ldr x16, #8 ; br x16 ; .quad func
        uint32_t thunk[4];
        thunk[0] = 0x58000050u;
        thunk[1] = 0xD61F0200u;
        uint64_t fn = (uint64_t)func;
        memcpy(&thunk[2], &fn, sizeof(fn));
        if (!wmem(addr, thunk, sizeof(thunk))) return false;
#ifdef __APPLE__
        sys_icache_invalidate((void *)addr, sizeof(thunk));
#endif
#else
        int32_t rel_offset = (int32_t)(func - (addr + 5));
        uint8_t jmp_buf[5];
        jmp_buf[0] = 0xE9; // jmp rel32 (x86/x86_64 only)
        memcpy(&jmp_buf[1], &rel_offset, 4);
        if (!wmem(addr, jmp_buf, sizeof(jmp_buf))) return false;
#endif
        hooks[hook_count].is_hooked = true;
        hook_count++;
    }
    return true;
}

bool unhook(void *address) {
    for (int i = 0; i < hook_count; i++) {
        if (hooks[i].address == (uintptr_t)address && hooks[i].is_hooked) {
            wmem(hooks[i].address, hooks[i].original_bytes, (size_t)hooks[i].original_size);
            hooks[i].is_hooked = false;
            for (int j = i; j < hook_count - 1; j++) {
                hooks[j] = hooks[j + 1];
            }
            hook_count--;
            return true;
        }
    }
    return false;
}

bool hook_is_hooked(void *address) {
    for (int i = 0; i < hook_count; i++) {
        if (hooks[i].address == (uintptr_t)address) return hooks[i].is_hooked;
    }
    return false;
}

void *get_original_function(void *address) {
    for (int i = 0; i < hook_count; i++) {
        if (hooks[i].address == (uintptr_t)address) return (void *)hooks[i].function;
    }
    return NULL;
}
