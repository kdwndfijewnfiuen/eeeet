#include "fishhook.h"
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>

#ifdef __LP64__
typedef struct mach_header_64 mach_header_t;
typedef struct segment_command_64 segment_command_t;
typedef struct section_64 section_t;
typedef struct nlist_64 nlist_t;
#define LC_SEGMENT_ARCH LC_SEGMENT_64
#else
typedef struct mach_header mach_header_t;
typedef struct segment_command segment_command_t;
typedef struct section section_t;
typedef struct nlist nlist_t;
#define LC_SEGMENT_ARCH LC_SEGMENT
#endif

static void perform_rebinding_with_section(struct rebinding rebindings[], size_t nel,
    section_t *sect, intptr_t slide, nlist_t *symtab, char *strtab, uint32_t *indirect) {
  if (!sect || !symtab || !strtab || !indirect) return;
  uint32_t *indirect_sym_indices = indirect + sect->reserved1;
  void **indirect_bindings = (void **)((uintptr_t)slide + sect->addr);
  for (uint32_t i = 0; i < sect->size / sizeof(void *); i++) {
    uint32_t symtab_index = indirect_sym_indices[i];
    if (symtab_index == INDIRECT_SYMBOL_ABS || symtab_index == INDIRECT_SYMBOL_LOCAL ||
        symtab_index == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS))
      continue;
    uint32_t strtab_offset = symtab[symtab_index].n_un.n_strx;
    char *symbol_name = strtab + strtab_offset;
    if (symbol_name[0] != '_') continue;
    for (size_t j = 0; j < nel; j++) {
      if (strcmp(&symbol_name[1], rebindings[j].name) == 0) {
        if (rebindings[j].replaced && indirect_bindings[i] != rebindings[j].replacement)
          *(rebindings[j].replaced) = indirect_bindings[i];
        indirect_bindings[i] = rebindings[j].replacement;
        break;
      }
    }
  }
}

static void rebind_symbols_for_image(struct rebinding *rebindings, size_t nel,
    const struct mach_header *header, intptr_t slide) {
  segment_command_t *cur_seg = NULL;
  segment_command_t *linkedit = NULL;
  struct symtab_command *symtab_cmd = NULL;
  struct dysymtab_command *dysym = NULL;
  uintptr_t cur = (uintptr_t)header + sizeof(mach_header_t);
  for (uint32_t i = 0; i < header->ncmds; i++, cur += cur_seg->cmdsize) {
    cur_seg = (segment_command_t *)cur;
    if (cur_seg->cmd == LC_SEGMENT_ARCH) {
      if (strcmp(cur_seg->segname, SEG_LINKEDIT) == 0) linkedit = cur_seg;
    } else if (cur_seg->cmd == LC_SYMTAB) {
      symtab_cmd = (struct symtab_command *)cur_seg;
    } else if (cur_seg->cmd == LC_DYSYMTAB) {
      dysym = (struct dysymtab_command *)cur_seg;
    }
  }
  if (!symtab_cmd || !dysym || !linkedit) return;
  uintptr_t linkedit_base = (uintptr_t)slide + linkedit->vmaddr - linkedit->fileoff;
  nlist_t *symtab = (nlist_t *)(linkedit_base + symtab_cmd->symoff);
  char *strtab = (char *)(linkedit_base + symtab_cmd->stroff);
  uint32_t *indirect = (uint32_t *)(linkedit_base + dysym->indirectsymoff);
  cur = (uintptr_t)header + sizeof(mach_header_t);
  for (uint32_t i = 0; i < header->ncmds; i++, cur += cur_seg->cmdsize) {
    cur_seg = (segment_command_t *)cur;
    if (cur_seg->cmd != LC_SEGMENT_ARCH) continue;
    if (strcmp(cur_seg->segname, SEG_DATA) != 0 &&
        strcmp(cur_seg->segname, "__DATA_CONST") != 0 &&
        strcmp(cur_seg->segname, "__AUTH_CONST") != 0) continue;
    section_t *sect0 = (section_t *)(cur + sizeof(segment_command_t));
    for (uint32_t j = 0; j < cur_seg->nsects; j++) {
      section_t *sect = &sect0[j];
      if ((sect->flags & SECTION_TYPE) == S_LAZY_SYMBOL_POINTERS ||
          (sect->flags & SECTION_TYPE) == S_NON_LAZY_SYMBOL_POINTERS) {
        perform_rebinding_with_section(rebindings, nel, sect, slide, symtab, strtab, indirect);
      }
    }
  }
}

static struct rebinding *g_rebindings = NULL;
static size_t g_nel = 0;
static void on_add_image(const struct mach_header *mh, intptr_t slide) {
  rebind_symbols_for_image(g_rebindings, g_nel, mh, slide);
}
int rebind_symbols(struct rebinding rebindings[], size_t rebindings_nel) {
  struct rebinding *copy = calloc(rebindings_nel, sizeof(struct rebinding));
  if (!copy) return -1;
  memcpy(copy, rebindings, sizeof(struct rebinding) * rebindings_nel);
  free(g_rebindings);
  g_rebindings = copy;
  g_nel = rebindings_nel;
  _dyld_register_func_for_add_image(on_add_image);
  return 0;
}
