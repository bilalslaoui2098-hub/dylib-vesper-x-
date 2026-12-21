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
#include <sys/types.h>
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

// Mach-O chained fixups structures (little-endian, 64-bit).
struct cf_header {
    uint32_t fixups_version;
    uint32_t starts_offset;
    uint32_t imports_offset;
    uint32_t symbols_offset;
    uint32_t imports_count;
    uint32_t imports_format;
    uint32_t symbols_format;
};

struct cf_starts_in_image {
    uint32_t seg_count;
    uint32_t seg_info_offset[1];
};

struct cf_starts_in_segment {
    uint32_t size;
    uint16_t page_size;
    uint16_t pointer_format;
    uint64_t segment_offset;
    uint32_t max_valid_pointer;
    uint16_t page_count;
    uint16_t page_start[1];
};

struct cf_import {
    uint32_t lib_ordinal : 8,
             weak_import : 1,
             name_offset : 23;
};

struct cf_import_addend {
    uint32_t lib_ordinal : 8,
             weak_import : 1,
             name_offset : 23;
    int32_t addend;
};

struct cf_import_addend64 {
    uint64_t lib_ordinal : 16,
             weak_import : 1,
             reserved : 15,
             name_offset : 32;
    uint64_t addend;
};

#define CF_PTR_64 2
#define CF_PTR_64_OFFSET 6
#define CF_START_NONE 0xFFFF
#define CF_START_MULTI 0x8000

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

static int name_matches(const char *a, const char *b) {
    if (!a || !b) return 0;
    if (*a == '_') a++;
    if (*b == '_') b++;
    return strcmp(a, b) == 0;
}

// Log every rebind into an app-image symbol-pointer section so a future
// crash log can show which slot dropped to 0 / was overwritten.
static void log_rebind(const char *image, const char *sname,
                       const char *segname, uint64_t slot_va,
                       void *old_val, void *new_val) {
    (void)image; (void)segname;
    if (!sname) sname = "(null)";
    fprintf(stderr, "[fishhook] %s %s %s va=%llx old=%p new=%p\n",
            image ? image : "?", sname, segname ? segname : "?",
            (unsigned long long)slot_va, old_val, new_val);
}

// Save the original pointer once and write the replacement. Never clobber
// a live slot with a NULL replacement (that turns the slot into a jump-to-0,
// which is the pc=0 / CODESIGNING-Invalid-Page crash seen in drawInMTKView).
static void patch_slot(void **slot, struct rebinding *r, int j) {
    if (*slot == r[j].replacement) return;
    if (r[j].replaced && !*r[j].replaced) *r[j].replaced = *slot;
    if (r[j].replacement != NULL) {
        *slot = r[j].replacement;
    }
}

// ---------- classic (indirect symbol table) rebinding ----------
static int rebind_classic(struct symtab_command *symtab, struct dysymtab_command *dysym,
                          struct segment_command_64 *linkedit, struct segment_command_64 *text_seg,
                          const struct mach_header_64 *mh, struct rebinding *r, int n) {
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
                    // Compare the exact section type. A bitmask test here also
                    // matches __thread_vars / init-func sections and corrupts
                    // TLS descriptors (crash in _tlv_get_addr at startup).
                    uint32_t stype = sec->flags & SECTION_TYPE;
                    if (stype != S_LAZY_SYMBOL_POINTERS && stype != S_NON_LAZY_SYMBOL_POINTERS) continue;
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
                        for (int j = 0; j < n; j++) {
                            if (!r[j].name || !name_matches(sname, r[j].name)) continue;
                            void *old = ptrs[p];
                            patch_slot(&ptrs[p], r, j);
                            log_rebind(NULL, sname, sec->sectname,
                                       (uint64_t)slide + (uint64_t)sec->addr + (uint64_t)p * sizeof(void *),
                                       old, ptrs[p]);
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

// ---------- chained fixups rebinding ----------
// Chain metadata lives in the fixups data, but the "next" links and bind
// ordinals live in the pointer slots themselves. dyld overwrites those slots
// at load time, so we read the slot chains from the on-disk image and patch
// the matching live slots in memory.
static const char *cf_import_name(const uint8_t *fixups, const struct cf_header *hdr, uint32_t ordinal, uint32_t datasize) {
    if (ordinal >= hdr->imports_count) return NULL;
    uint32_t name_off;
    if (hdr->imports_format == 1) {
        const struct cf_import *imps = (const struct cf_import *)(fixups + hdr->imports_offset);
        name_off = imps[ordinal].name_offset;
    } else if (hdr->imports_format == 2) {
        const struct cf_import_addend *imps = (const struct cf_import_addend *)(fixups + hdr->imports_offset);
        name_off = imps[ordinal].name_offset;
    } else if (hdr->imports_format == 3) {
        const struct cf_import_addend64 *imps = (const struct cf_import_addend64 *)(fixups + hdr->imports_offset);
        name_off = (uint32_t)imps[ordinal].name_offset;
    } else {
        return NULL;
    }
    uint64_t off = (uint64_t)hdr->symbols_offset + name_off;
    if (off >= datasize) return NULL;
    const char *s = (const char *)(fixups + off);
    // Require NUL terminator inside the fixups blob.
    size_t maxlen = (size_t)(datasize - off);
    if (memchr(s, 0, maxlen > 4096 ? 4096 : maxlen) == NULL) return NULL;
    return s;
}

static int rebind_chained(const struct mach_header_64 *mh, const char *path,
                          struct linkedit_data_command *fixcmd,
                          struct segment_command_64 *linkedit, struct segment_command_64 *text_seg,
                          struct segment_command_64 **segs, uint32_t nsegs,
                          struct rebinding *r, int n) {
    if (!path || !fixcmd || !linkedit || !text_seg) return 0;
    if (fixcmd->datasize < sizeof(struct cf_header)) return 0;
    if (fixcmd->dataoff < linkedit->fileoff) return 0;
    if ((uint64_t)fixcmd->dataoff + fixcmd->datasize > (uint64_t)linkedit->fileoff + linkedit->filesize) return 0;

    intptr_t slide = (intptr_t)((uintptr_t)mh - (uintptr_t)text_seg->vmaddr);
    uintptr_t linkedit_base = (uintptr_t)slide + (uintptr_t)linkedit->vmaddr - (uintptr_t)linkedit->fileoff;
    const uint8_t *fixups = (const uint8_t *)(linkedit_base + fixcmd->dataoff);
    const uint32_t datasize = fixcmd->datasize;
    const struct cf_header *hdr = (const struct cf_header *)fixups;

    if (hdr->fixups_version != 0) return 0;
    if (hdr->symbols_format != 0) return 0;
    if (hdr->imports_format < 1 || hdr->imports_format > 3) return 0;
    if (hdr->starts_offset >= datasize || hdr->imports_offset >= datasize || hdr->symbols_offset >= datasize) return 0;

    const struct cf_starts_in_image *starts = (const struct cf_starts_in_image *)(fixups + hdr->starts_offset);
    if ((uint64_t)hdr->starts_offset + sizeof(uint32_t) > datasize) return 0;
    uint32_t seg_count = starts->seg_count;
    if (seg_count > 256) return 0;
    if ((uint64_t)hdr->starts_offset + sizeof(uint32_t) + (uint64_t)seg_count * sizeof(uint32_t) > datasize) return 0;

    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;

    int patched = 0;
    uint8_t *pagebuf = NULL;
    size_t pagebuf_cap = 0;

    for (uint32_t si = 0; si < seg_count; si++) {
        uint32_t info_off = starts->seg_info_offset[si];
        if (!info_off) continue;
        if ((uint64_t)hdr->starts_offset + info_off + sizeof(struct cf_starts_in_segment) > datasize) continue;
        const struct cf_starts_in_segment *ss = (const struct cf_starts_in_segment *)((const uint8_t *)starts + info_off);
        if (ss->size < sizeof(struct cf_starts_in_segment)) continue;
        if ((uint64_t)hdr->starts_offset + info_off + ss->size > datasize) continue;
        if (ss->page_size == 0 || (ss->page_size & (ss->page_size - 1)) != 0) continue;
        if (ss->pointer_format != CF_PTR_64 && ss->pointer_format != CF_PTR_64_OFFSET) continue;
        if (si >= nsegs) continue;
        const struct segment_command_64 *seg = segs[si];
        if (!seg || seg->cmdsize < sizeof(struct segment_command_64)) continue;
        // This segment must map file bytes at the same page layout.
        if (seg->fileoff == 0 && seg->filesize == 0) continue;
        uint64_t expect_off = (uint64_t)(seg->vmaddr - text_seg->vmaddr);
        if (expect_off != ss->segment_offset) continue;
        uint32_t npages = ss->page_count;
        if ((uint64_t)sizeof(struct cf_starts_in_segment) + (npages > 0 ? (uint64_t)(npages - 1) * sizeof(uint16_t) : 0) > ss->size) continue;
        if ((uint64_t)npages * ss->page_size > seg->filesize + ss->page_size) continue;

        for (uint32_t pi = 0; pi < npages; pi++) {
            uint16_t start = ss->page_start[pi];
            if (start == CF_START_NONE) continue;
            if (start & CF_START_MULTI) continue;
            if (start > ss->page_size || ss->page_size - start < 8) continue;

            uint64_t file_page = seg->fileoff + (uint64_t)pi * ss->page_size;

            if (ss->page_size > pagebuf_cap) {
                uint8_t *nb = (uint8_t *)realloc(pagebuf, ss->page_size);
                if (!nb) break;
                pagebuf = nb;
                pagebuf_cap = ss->page_size;
            }
            if (fseeko(fp, (off_t)file_page, SEEK_SET) != 0) continue;
            if (fread(pagebuf, 1, ss->page_size, fp) != ss->page_size) continue;

            uintptr_t runtime_page = (uintptr_t)slide + (uintptr_t)seg->vmaddr + (uintptr_t)pi * ss->page_size;
            if (!make_page_writable((void *)runtime_page, ss->page_size)) continue;
            uint64_t off = start;
            for (int guard = 0; guard < 200000; guard++) {
                if (off + 8 > ss->page_size) break;
                uint64_t val;
                memcpy(&val, pagebuf + off, sizeof(val));
                int is_bind = (int)((val >> 63) & 1);
                uint32_t next = (uint32_t)((val >> 51) & 0xFFF);
                if (is_bind) {
                    uint32_t ordinal = (uint32_t)(val & 0xFFFFFF);
                    const char *sname = cf_import_name(fixups, hdr, ordinal, datasize);
                    if (sname) {
                        for (int j = 0; j < n; j++) {
                            if (!r[j].name || !name_matches(sname, r[j].name)) continue;
                            patch_slot((void **)(runtime_page + off), r, j);
                            patched = 1;
                            break;
                        }
                    }
                }
                if (next == 0) break;
                off += (uint64_t)next * 4;
            }
        }
    }

    free(pagebuf);
    fclose(fp);
    return patched;
}

static int rebind_one_image(const struct mach_header *header, const char *path, struct rebinding *r, int n) {
    if (!header || !r || n <= 0) return 0;
    const struct mach_header_64 *mh = (const struct mach_header_64 *)header;
    if (mh->magic != MH_MAGIC_64) return 0;

    struct symtab_command *symtab = NULL;
    struct dysymtab_command *dysym = NULL;
    struct linkedit_data_command *fixcmd = NULL;
    struct segment_command_64 *linkedit = NULL;
    struct segment_command_64 *text_seg = NULL;
    struct segment_command_64 *segs[256];
    uint32_t nsegs = 0;

    const struct load_command *lc = (const struct load_command *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmdsize == 0) break;
        if (lc->cmd == LC_SYMTAB) symtab = (struct symtab_command *)lc;
        else if (lc->cmd == LC_DYSYMTAB) dysym = (struct dysymtab_command *)lc;
        else if (lc->cmd == LC_DYLD_CHAINED_FIXUPS) fixcmd = (struct linkedit_data_command *)lc;
        else if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *seg = (struct segment_command_64 *)lc;
            if (nsegs < 256) segs[nsegs++] = seg;
            if (strcmp(seg->segname, "__LINKEDIT") == 0) linkedit = seg;
            else if (strcmp(seg->segname, "__TEXT") == 0) text_seg = seg;
        }
        lc = (const struct load_command *)((uintptr_t)lc + lc->cmdsize);
    }

    if (fixcmd) {
        return rebind_chained(mh, path, fixcmd, linkedit, text_seg, segs, nsegs, r, n);
    }
    return rebind_classic(symtab, dysym, linkedit, text_seg, mh, r, n);
}

int rebind_symbols_image(void *header, intptr_t slide, struct rebinding rebindings[], size_t rebindings_nel) {
    (void)slide;
    return rebind_one_image((const struct mach_header *)header, NULL, rebindings, (int)rebindings_nel);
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
        rebind_one_image(mh, name, rebindings, (int)rebindings_nel);
    }
    return 0;
}

void fishhook_apply(struct rebinding *r, int n) { rebind_symbols(r, (size_t)n); }
