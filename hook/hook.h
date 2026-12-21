#ifndef hook_h
#define hook_h

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define MAX_HOOKS 32

// hook.c is compiled as C, but ImGuiDrawView.mm is Objective-C++.
// Without extern "C" the C++ caller looks for mangled names
// (__Z4hook...) that do not exist; dyld leaves the slot NULL and the
// call jumps to address 0 during -loadView.
#define HOOK_EXPORT __attribute__((visibility("default")))

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uintptr_t address;
    uintptr_t function;
    uint8_t  original_bytes[16];
    uint8_t  hook_bytes[16];
    int      original_size;
    bool     is_hooked;
} hook_t;

HOOK_EXPORT extern bool hook(void *address[], void *function[], int count);
HOOK_EXPORT extern bool unhook(void *address);
HOOK_EXPORT extern bool hook_init(void);
HOOK_EXPORT extern bool hook_is_hooked(void *address);
HOOK_EXPORT extern void* get_original_function(void *address);

// Path redirection helpers (defined in hook.c)
extern bool redirect_to_clean_c(const char *path, char *out, size_t outlen);
extern bool is_suspicious(const char *p);
extern bool is_ufw_path(const char *p);
extern bool is_game_bundle_path(const char *p);

#ifdef __cplusplus
}
#endif

#endif /* hook_h */