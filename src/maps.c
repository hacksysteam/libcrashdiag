#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "internal.h"

typedef struct parsed_maps_line {
  uintptr_t start;
  uintptr_t end;
  uintptr_t offset;
  bool executable;
  bool has_path;
  char path[PATH_MAX];
} parsed_maps_line;

typedef bool (*maps_line_callback)(const parsed_maps_line* line, void* opaque);

static bool libcrashdiag_is_hex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

static unsigned libcrashdiag_hex_value(char c) {
  if (c >= '0' && c <= '9') {
    return (unsigned)(c - '0');
  }
  if (c >= 'a' && c <= 'f') {
    return (unsigned)(10 + (c - 'a'));
  }
  return (unsigned)(10 + (c - 'A'));
}

static void libcrashdiag_skip_spaces(const char** cursor, const char* end) {
  while (*cursor < end && **cursor == ' ') {
    ++(*cursor);
  }
}

static bool libcrashdiag_parse_hex(const char** cursor, const char* end,
                                   uintptr_t* value_out) {
  uintptr_t value = 0U;
  bool consumed = false;

  if (!cursor || !value_out) {
    return false;
  }

  while (*cursor < end && libcrashdiag_is_hex(**cursor)) {
    unsigned digit = libcrashdiag_hex_value(**cursor);
    if (value > (UINTPTR_MAX >> 4)) {
      return false;
    }
    value = (value << 4) | (uintptr_t)digit;
    ++(*cursor);
    consumed = true;
  }

  if (!consumed) {
    return false;
  }

  *value_out = value;
  return true;
}

static void libcrashdiag_strip_deleted_suffix(char* path) {
  static const char deleted_suffix[] = " (deleted)";
  const size_t suffix_len = sizeof(deleted_suffix) - 1U;
  size_t path_len;

  if (!path) {
    return;
  }

  path_len = strlen(path);
  if (path_len >= suffix_len &&
      memcmp(path + path_len - suffix_len, deleted_suffix, suffix_len) == 0) {
    path[path_len - suffix_len] = '\0';
  }
}

static bool libcrashdiag_parse_maps_line(const char* line,
                                         parsed_maps_line* out) {
  const char* cursor;
  const char* end;
  const char* perms_begin;
  const char* path_begin;
  const char* path_end;
  size_t path_len;

  if (!line || !out) {
    return false;
  }

  memset(out, 0, sizeof(*out));
  end = line + strlen(line);
  cursor = line;

  if (!libcrashdiag_parse_hex(&cursor, end, &out->start)) {
    return false;
  }
  if (cursor >= end || *cursor != '-') {
    return false;
  }
  ++cursor;
  if (!libcrashdiag_parse_hex(&cursor, end, &out->end)) {
    return false;
  }
  if (out->end <= out->start) {
    return false;
  }

  libcrashdiag_skip_spaces(&cursor, end);
  perms_begin = cursor;
  while (cursor < end && *cursor != ' ') {
    ++cursor;
  }
  if (cursor - perms_begin < 3) {
    return false;
  }
  out->executable = perms_begin[2] == 'x';

  libcrashdiag_skip_spaces(&cursor, end);
  if (!libcrashdiag_parse_hex(&cursor, end, &out->offset)) {
    return false;
  }

  libcrashdiag_skip_spaces(&cursor, end);
  while (cursor < end && *cursor != ' ') {
    ++cursor;
  }
  libcrashdiag_skip_spaces(&cursor, end);
  while (cursor < end && *cursor != ' ') {
    ++cursor;
  }
  libcrashdiag_skip_spaces(&cursor, end);

  if (cursor >= end) {
    return true;
  }

  path_begin = cursor;
  path_end = end;
  while (path_end > path_begin && path_end[-1] == ' ') {
    --path_end;
  }
  path_len = (size_t)(path_end - path_begin);
  if (path_len == 0U) {
    return true;
  }
  if (path_len >= sizeof(out->path)) {
    path_len = sizeof(out->path) - 1U;
  }
  memcpy(out->path, path_begin, path_len);
  out->path[path_len] = '\0';
  libcrashdiag_strip_deleted_suffix(out->path);
  out->has_path = out->path[0] != '\0';
  return true;
}

static bool libcrashdiag_scan_maps_fd(int fd, maps_line_callback callback,
                                      void* opaque, bool* stopped_early) {
  char buffer[8192];
  size_t used = 0U;

  if (fd < 0 || !callback) {
    return false;
  }

  if (stopped_early) {
    *stopped_early = false;
  }

  for (;;) {
    ssize_t read_count =
        libcrashdiag_sys_read(fd, buffer + used, sizeof(buffer) - used);
    size_t data_len;
    size_t line_start = 0U;
    size_t i;

    if (read_count < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }

    if (read_count == 0) {
      break;
    }

    data_len = used + (size_t)read_count;
    for (i = 0; i < data_len; ++i) {
      if (buffer[i] != '\n') {
        continue;
      }
      buffer[i] = '\0';
      if (i > line_start) {
        parsed_maps_line line;
        if (libcrashdiag_parse_maps_line(buffer + line_start, &line) &&
            callback(&line, opaque)) {
          if (stopped_early) {
            *stopped_early = true;
          }
          return true;
        }
      }
      line_start = i + 1U;
    }

    if (line_start == 0U && data_len == sizeof(buffer)) {
      used = 0U;
      continue;
    }
    used = data_len - line_start;
    if (used > 0U) {
      memmove(buffer, buffer + line_start, used);
    }
  }

  if (used > 0U) {
    parsed_maps_line line;
    buffer[used] = '\0';
    if (libcrashdiag_parse_maps_line(buffer, &line) &&
        callback(&line, opaque)) {
      if (stopped_early) {
        *stopped_early = true;
      }
      return true;
    }
  }

  return true;
}

static bool libcrashdiag_scan_maps(maps_line_callback callback, void* opaque,
                                   bool* stopped_early) {
  bool result;
  int fd = libcrashdiag_sys_open_readonly("/proc/self/maps");

  if (fd < 0) {
    return false;
  }

  result = libcrashdiag_scan_maps_fd(fd, callback, opaque, stopped_early);
  libcrashdiag_sys_close(fd);
  return result;
}

typedef struct find_module_ctx {
  uintptr_t pc;
  bool found;
  char hit_path[PATH_MAX];
  uintptr_t module_offset;
} find_module_ctx;

typedef struct find_mapping_ctx {
  uintptr_t address;
  bool found;
  uintptr_t start;
  uintptr_t end;
} find_mapping_ctx;

static bool libcrashdiag_find_module_line_cb(const parsed_maps_line* line,
                                             void* opaque) {
  find_module_ctx* ctx = (find_module_ctx*)opaque;

  if (!line || !ctx) {
    return false;
  }
  if (!line->executable || !line->has_path) {
    return false;
  }
  if (!(ctx->pc >= line->start && ctx->pc < line->end)) {
    return false;
  }

  if (ctx->pc < line->start ||
      line->offset > UINTPTR_MAX - (ctx->pc - line->start)) {
    return false;
  }
  ctx->found = true;
  libcrashdiag_copy_cstr(ctx->hit_path, sizeof(ctx->hit_path), line->path);
  ctx->module_offset = (ctx->pc - line->start) + line->offset;
  return true;
}

static bool libcrashdiag_find_mapping_line_cb(const parsed_maps_line* line,
                                              void* opaque) {
  find_mapping_ctx* ctx = (find_mapping_ctx*)opaque;

  if (!line || !ctx || ctx->found) {
    return false;
  }
  if (!(ctx->address >= line->start && ctx->address < line->end)) {
    return false;
  }

  ctx->found = true;
  ctx->start = line->start;
  ctx->end = line->end;
  return true;
}

bool libcrashdiag_find_module_for_pc(uintptr_t pc, char* module_path,
                                     size_t module_path_size,
                                     uintptr_t* module_offset) {
  find_module_ctx ctx;

  if (!module_path || module_path_size == 0U || !module_offset) {
    return false;
  }

  module_path[0] = '\0';
  *module_offset = 0U;

  memset(&ctx, 0, sizeof(ctx));
  ctx.pc = pc;
  if (!libcrashdiag_scan_maps(libcrashdiag_find_module_line_cb, &ctx, NULL) ||
      !ctx.found || ctx.hit_path[0] == '\0') {
    return false;
  }

  libcrashdiag_copy_cstr(module_path, module_path_size, ctx.hit_path);
  *module_offset = ctx.module_offset;
  return true;
}

bool libcrashdiag_find_mapping_for_address(uintptr_t address,
                                           uintptr_t* mapping_start,
                                           uintptr_t* mapping_end) {
  find_mapping_ctx ctx;

  if (!mapping_start || !mapping_end) {
    return false;
  }

  *mapping_start = 0U;
  *mapping_end = 0U;
  memset(&ctx, 0, sizeof(ctx));
  ctx.address = address;

  if (!libcrashdiag_scan_maps(libcrashdiag_find_mapping_line_cb, &ctx, NULL) ||
      !ctx.found || ctx.end <= ctx.start) {
    return false;
  }

  *mapping_start = ctx.start;
  *mapping_end = ctx.end;
  return true;
}

#ifdef LIBCRASHDIAG_INTERNAL_TESTING
bool libcrashdiag_test_find_module_for_pc_in_maps_text(
    const char* maps_text, size_t maps_text_size, uintptr_t pc,
    char* module_path, size_t module_path_size, uintptr_t* module_offset) {
  int pipe_fds[2];
  find_module_ctx ctx;
  size_t written = 0U;
  bool scan_ok;

  if (!maps_text || !module_path || module_path_size == 0U || !module_offset) {
    return false;
  }

  module_path[0] = '\0';
  *module_offset = 0U;

  if (pipe(pipe_fds) != 0) {
    return false;
  }

  while (written < maps_text_size) {
    ssize_t write_count =
        write(pipe_fds[1], maps_text + written, maps_text_size - written);
    if (write_count < 0) {
      if (errno == EINTR) {
        continue;
      }
      libcrashdiag_sys_close(pipe_fds[0]);
      libcrashdiag_sys_close(pipe_fds[1]);
      return false;
    }
    written += (size_t)write_count;
  }
  libcrashdiag_sys_close(pipe_fds[1]);

  memset(&ctx, 0, sizeof(ctx));
  ctx.pc = pc;
  scan_ok = libcrashdiag_scan_maps_fd(
      pipe_fds[0], libcrashdiag_find_module_line_cb, &ctx, NULL);
  libcrashdiag_sys_close(pipe_fds[0]);
  if (!scan_ok || !ctx.found || ctx.hit_path[0] == '\0') {
    return false;
  }

  libcrashdiag_copy_cstr(module_path, module_path_size, ctx.hit_path);
  *module_offset = ctx.module_offset;
  return true;
}
#endif
