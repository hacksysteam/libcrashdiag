#ifndef LIBCRASHDIAG_INTERNAL_H
#define LIBCRASHDIAG_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

bool libcrashdiag_lookup_elf_symbol_by_offset(const char* module_path,
                                              uintptr_t module_offset,
                                              char* symbol_name,
                                              size_t symbol_name_size,
                                              uintptr_t* symbol_value_out);

bool libcrashdiag_find_module_for_pc(uintptr_t pc, char* module_path,
                                     size_t module_path_size,
                                     uintptr_t* module_offset);
bool libcrashdiag_find_mapping_for_address(uintptr_t address,
                                           uintptr_t* mapping_start,
                                           uintptr_t* mapping_end);

void libcrashdiag_copy_cstr(char* dst, size_t dst_size, const char* src);
size_t libcrashdiag_cstr_len(const char* src);

int libcrashdiag_sys_open_readonly(const char* path);
ssize_t libcrashdiag_sys_read(int fd, void* buffer, size_t size);
ssize_t libcrashdiag_sys_pread(int fd, void* buffer, size_t size,
                               uint64_t offset);
int libcrashdiag_sys_close(int fd);

#ifdef LIBCRASHDIAG_INTERNAL_TESTING
bool libcrashdiag_test_find_module_for_pc_in_maps_text(
    const char* maps_text, size_t maps_text_size, uintptr_t pc,
    char* module_path, size_t module_path_size, uintptr_t* module_offset);
#endif

#endif /* LIBCRASHDIAG_INTERNAL_H */
