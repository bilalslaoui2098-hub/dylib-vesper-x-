#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/nlist.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <stdint.h>
#include "fishhook.h"

#ifndef INDIRECT_SYMBOL_LOCAL
#define INDIRECT_SYMBOL_LOCAL 0x80000000
#endif
#ifndef INDIRECT_SYMBOL_ABS
#define INDIRECT_SYMBOL_ABS 0x40000000
#endif
#ifndef LC_DYLD_CHAINED_FIXUPS
#define LC_DYLD_CHAINED_FIXUPS 0x80000034
#endif

static int make_page_writable(void *addr, size_t len) {
    vm_address_t page = (vm_address_t)addr & ~(vm_page_size - 1);
    vm_size_t map_len = ((vm_address_t)addr + len - page + vm_page_size - 1) & ~(vm_page_size - 1);
    kern_return_t kr = vm_protect(mach_task_self(),
                                  page,
                                  map_len,
                                  FALSE,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    return (kr == KERN_SUCCESS);
}

// Only patch images that belong to the app bundle (app executable,
// UnityFramework, embedded frameworks). Never touch system / cryptex /
// shared-cache images.
static int is_app_image(const char *name) {
    if (!name) return 0;
    if (strncmp(name, "/usr/lib/", 9) == 0) return 0;
    if (strncmp(name, "/System/", 8) == 0) return 0;
    if (strncmp(name, "/private/preboot/", 17) == 0) return 0;
    if (strncmp(name, "/Library/Apple/", 15) == 0) return 0;
    return strstr(name, ".app/") != NULL;
}

static int rebind_one_image(const struct mach_header *header, struct rebinding *r, int n) {
    if (!header || !r || n <= 0) return 0;
    const struct mach_header_64 *mh = (const struct mach_header_64 *)header;
    if (mh->magic != MH_MAGIC_64) return 0;

    struct symtab_command *symtab = NULL;
    struct dysymtab_command *dysym = NULL;
    struct segment_command_64 *linkedit = NULL;
    struct segment_command_64 *text_seg = NULL;
    int chained = 0;

    const struct load_command *lc = (const struct load_command *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmdsize == 0) break;
        if (lc->cmd == LC_SYMTAB) symtab = (struct symtab_command *)lc;
        else if (lc->cmd == LC_DYSYMTAB) dysym = (struct dysymtab_command *)lc;
        else if (lc->cmd == LC_DYLD_CHAINED_FIXUPS) chained = 1;
        else if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *seg = (struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__LINKEDIT") == 0) linkedit = seg;
            else if (strcmp(seg->segname, "__TEXT") == 0) text_seg = seg;
        }
        lc = (const struct load_command *)((uintptr_t)lc + lc->cmdsize);
    }
    // Chained-fixups images do not use the classic indirect symbol table:
    // reserved1 is zero and indirectsymoff is not valid. Skip them safely.
    if (chained) return 0;
    if (!symtab || !dysym || !linkedit || !text_seg) return 0;
    if (symtab->nsyms == 0 || symtab->strsize == 0 || dysym->nindirectsyms == 0) return 0;

    // Validate symtab / indirect table bounds against __LINKEDIT file range.
    uint64_t le_lo = linkedit->fileoff;
    uint64_t le_hi = linkedit->fileoff + linkedit->filesize;
    uint64_t sym_end = (uint64_t)symtab->symoff + (uint64_t)symtab->nsyms * sizeof(struct nlist_64);
    uint64_t str_end = (uint64_t)symtab->stroff + (uint64_t)symtab->strsize;
    uint64_t ind_end = (uint64_t)dysym->indirectsymoff + (uint64_t)dysym->nindirectsyms * sizeof(uint32_t);
    if (symtab->symoff < le_lo || sym_end > le_hi) return 0;
    if (symtab->stroff < le_lo || str_end > le_hi) return 0;
    if (dysym->indirectsymoff < le_lo || ind_end > le_hi) return 0;

    intptr_t slide = (intptr_t)((uintptr_t)mh - (uintptr_t)text_seg->vmaddr);
    uintptr_t linkedit_base = (uintptr_t)slide + (uintptr_t)linkedit->vmaddr - (uintptr_t)linkedit->fileoff;
    struct nlist_64 *nl = (struct nlist_64 *)(linkedit_base + symtab->symoff);
    char *str = (char *)(linkedit_base + symtab->stroff);
    uint32_t *indirects = (uint32_t *)(linkedit_base + dysym->indirectsymoff);

    const struct segment_command_64 *seg = (const struct segment_command_64 *)(mh + 1);
    for (uint32_t k = 0; k < mh->ncmds; k++) {
        if (seg->cmdsize == 0) break;
        if (seg->cmd == LC_SEGMENT_64) {
            if (strcmp(seg->segname, "__DATA") == 0 || strcmp(seg->segname, "__DATA_CONST") == 0) {
                struct section_64 *sec = (struct section_64 *)(seg + 1);
                for (uint32_t s = 0; s < seg->nsects; s++, sec++) {
                    if (!(sec->flags & (S_LAZY_SYMBOL_POINTERS | S_NON_LAZY_SYMBOL_POINTERS))) continue;
                    // Keep the whole section inside its segment.
                    if (sec->addr < seg->vmaddr) continue;
                    if (sec->addr + sec->size > seg->vmaddr + seg->vmsize) continue;
                    size_t count = sec->size / sizeof(void *);
                    if (count == 0) continue;
                    void **ptrs = (void **)((uintptr_t)slide + (uintptr_t)sec->addr);
                    if (!make_page_writable(ptrs, sec->size)) continue;
                    for (size_t p = 0; p < count; p++) {
                        if (!ptrs[p]) continue;
                        uint32_t symidx = sec->reserved1 + (uint32_t)p;
                        if (symidx >= dysym->nindirectsyms) continue;
                        uint32_t idx = indirects[symidx];
                        if (idx == INDIRECT_SYMBOL_ABS || idx == INDIRECT_SYMBOL_LOCAL || idx >= symtab->nsyms) continue;
                        struct nlist_64 *e = &nl[idx];
                        if (e->n_un.n_strx == 0 || e->n_un.n_strx >= symtab->strsize) continue;
                        const char *sname = str + e->n_un.n_strx;
                        if (*sname == '_') sname++;
                        for (int j = 0; j < n; j++) {
                            if (!r[j].name || strcmp(sname, r[j].name) != 0) continue;
                            if (ptrs[p] == r[j].replacement) break;
                            if (r[j].replaced && !*r[j].replaced) *r[j].replaced = ptrs[p];
                            ptrs[p] = r[j].replacement;
                            break;
                        }
                    }
                }
            }
        }
        seg = (const struct segment_command_64 *)((uintptr_t)seg + seg->cmdsize);
    }
    return 1;
}

int rebind_symbols_image(void *header, intptr_t slide, struct rebinding rebindings[], size_t rebindings_nel) {
    (void)slide;
    return rebind_one_image((const struct mach_header *)header, rebindings, (int)rebindings_nel);
}

int rebind_symbols(struct rebinding rebindings[], size_t rebindings_nel) {
    Dl_info self_info;
    const void *self_header = NULL;
    if (dladdr((const void *)&rebind_symbols, &self_info)) self_header = self_info.dli_fbase;

    uint32_t nimg = _dyld_image_count();
    for (uint32_t img = 0; img < nimg; img++) {
        const char *name = _dyld_get_image_name(img);
        if (!is_app_image(name)) continue;
        const struct mach_header *mh = _dyld_get_image_header(img);
        if (!mh) continue;
        if (self_header && (const void *)mh == self_header) continue;
        rebind_one_image(mh, rebindings, (int)rebindings_nel);
    }
    return 0;
}

void fishhook_apply(struct rebinding *r, int n) { rebind_symbols(r, (size_t)n); }
