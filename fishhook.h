#ifndef FISHHOOK_H
#define FISHHOOK_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct rebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

int rebind_symbols(struct rebinding rebindings[], size_t rebindings_nel);
void fishhook_apply(struct rebinding *r, int n);

#ifdef __cplusplus
}
#endif

#endif /* FISHHOOK_H */
