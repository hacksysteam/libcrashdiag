#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

#include "internal.h"
#include "libcrashdiag/libcrashdiag.h"

#define TAG_MAX 64U
#define COMPONENT_MAX 64U
#define LINE_MAX_CHARS 2048U

typedef struct log_builder {
  char data[LINE_MAX_CHARS];
  size_t len;
} log_builder;

typedef enum length_modifier {
  LEN_NONE = 0,
  LEN_L = 1,
  LEN_LL = 2,
  LEN_Z = 3,
} length_modifier;

static int g_log_fd = -1;
static bool g_log_stderr = true;
static char g_log_tag[TAG_MAX] = "libcrashdiag";
static char g_log_component[COMPONENT_MAX] = "crashdiag";

static void libcrashdiag_write_fd_all(int fd, const char* data, size_t length) {
  size_t offset = 0;

  if (fd < 0 || !data || length == 0) {
    return;
  }

  while (offset < length) {
    ssize_t rc = write(fd, data + offset, length - offset);

    if (rc > 0) {
      offset += (size_t)rc;
      continue;
    }
    if (rc < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
}

void libcrashdiag_log_write_raw(const char* data, size_t length) {
  if (!data || length == 0) {
    return;
  }

  if (g_log_stderr) {
    libcrashdiag_write_fd_all(STDERR_FILENO, data, length);
  }
  if (g_log_fd >= 0 && (!g_log_stderr || g_log_fd != STDERR_FILENO)) {
    libcrashdiag_write_fd_all(g_log_fd, data, length);
  }
}

void libcrashdiag_log_set_tag(const char* tag) {
  if (!tag || tag[0] == '\0') {
    return;
  }

  libcrashdiag_copy_cstr(g_log_tag, sizeof(g_log_tag), tag);
}

void libcrashdiag_log_set_component(const char* component) {
  if (!component || component[0] == '\0') {
    return;
  }

  libcrashdiag_copy_cstr(g_log_component, sizeof(g_log_component), component);
}

void libcrashdiag_log_init(const libcrashdiag_log_config* config) {
  if (!config) {
    return;
  }

  g_log_fd = config->fd;
  g_log_stderr = config->log_to_stderr;

  if (config->project_tag && config->project_tag[0] != '\0') {
    libcrashdiag_copy_cstr(g_log_tag, sizeof(g_log_tag), config->project_tag);
  }
  if (config->component_tag && config->component_tag[0] != '\0') {
    libcrashdiag_copy_cstr(g_log_component, sizeof(g_log_component),
                           config->component_tag);
  }
}

void libcrashdiag_log_set_fd(int fd) { g_log_fd = fd; }

void libcrashdiag_log_set_stderr(bool enabled) { g_log_stderr = enabled; }

static void libcrashdiag_builder_append_char(log_builder* builder, char ch) {
  if (!builder || builder->len + 1 >= sizeof(builder->data)) {
    return;
  }

  builder->data[builder->len++] = ch;
}

static void libcrashdiag_builder_append_bytes(log_builder* builder,
                                              const char* data, size_t length) {
  size_t i;

  if (!builder || !data || length == 0) {
    return;
  }

  for (i = 0; i < length && builder->len + 1 < sizeof(builder->data); ++i) {
    builder->data[builder->len++] = data[i];
  }
}

static void libcrashdiag_builder_append_padding(log_builder* builder, char ch,
                                                int width) {
  int i;

  if (!builder || width <= 0) {
    return;
  }

  for (i = 0; i < width && builder->len + 1 < sizeof(builder->data); ++i) {
    builder->data[builder->len++] = ch;
  }
}

static size_t libcrashdiag_u64_to_digits(unsigned long long value,
                                         unsigned base, bool uppercase,
                                         char* out, size_t out_size) {
  static const char lower_digits[] = "0123456789abcdef";
  static const char upper_digits[] = "0123456789ABCDEF";
  const char* alphabet = uppercase ? upper_digits : lower_digits;
  char reversed[64];
  size_t rev_len = 0;
  size_t i;

  if (!out || out_size == 0 || base < 2 || base > 16) {
    return 0;
  }

  do {
    reversed[rev_len++] = alphabet[value % base];
    value /= base;
  } while (value != 0 && rev_len < sizeof(reversed));

  if (rev_len + 1 > out_size) {
    rev_len = out_size - 1;
  }

  for (i = 0; i < rev_len; ++i) {
    out[i] = reversed[rev_len - 1 - i];
  }
  out[rev_len] = '\0';
  return rev_len;
}

static bool libcrashdiag_is_digit(char ch) { return ch >= '0' && ch <= '9'; }

static void libcrashdiag_builder_append_string(log_builder* builder,
                                               const char* text, int width,
                                               int precision, bool left_align) {
  size_t text_len;
  size_t emit_len;
  int pad;

  if (!text) {
    text = "(null)";
  }

  text_len = libcrashdiag_cstr_len(text);
  emit_len = text_len;
  if (precision >= 0 && emit_len > (size_t)precision) {
    emit_len = (size_t)precision;
  }

  pad = width - (int)emit_len;
  if (pad < 0) {
    pad = 0;
  }

  if (!left_align) {
    libcrashdiag_builder_append_padding(builder, ' ', pad);
  }
  libcrashdiag_builder_append_bytes(builder, text, emit_len);
  if (left_align) {
    libcrashdiag_builder_append_padding(builder, ' ', pad);
  }
}

static void libcrashdiag_builder_append_unsigned(log_builder* builder,
                                                 unsigned long long value,
                                                 unsigned base, bool uppercase,
                                                 int width, bool left_align,
                                                 bool zero_pad) {
  char digits[64];
  size_t digit_len;
  int pad;

  digit_len = libcrashdiag_u64_to_digits(value, base, uppercase, digits,
                                         sizeof(digits));

  pad = width - (int)digit_len;
  if (pad < 0) {
    pad = 0;
  }

  if (!left_align) {
    libcrashdiag_builder_append_padding(builder, zero_pad ? '0' : ' ', pad);
  }
  libcrashdiag_builder_append_bytes(builder, digits, digit_len);
  if (left_align) {
    libcrashdiag_builder_append_padding(builder, ' ', pad);
  }
}

static void libcrashdiag_builder_append_signed(log_builder* builder,
                                               long long value, int width,
                                               bool left_align, bool zero_pad) {
  unsigned long long magnitude;
  bool negative = value < 0;
  char digits[64];
  size_t digit_len;
  int pad;

  if (negative) {
    magnitude = (unsigned long long)(-(value + 1)) + 1ULL;
  } else {
    magnitude = (unsigned long long)value;
  }

  digit_len =
      libcrashdiag_u64_to_digits(magnitude, 10, false, digits, sizeof(digits));
  pad = width - (int)digit_len - (negative ? 1 : 0);
  if (pad < 0) {
    pad = 0;
  }

  if (!left_align) {
    if (zero_pad && negative) {
      libcrashdiag_builder_append_char(builder, '-');
      negative = false;
    }
    libcrashdiag_builder_append_padding(builder, zero_pad ? '0' : ' ', pad);
  }
  if (negative) {
    libcrashdiag_builder_append_char(builder, '-');
  }
  libcrashdiag_builder_append_bytes(builder, digits, digit_len);
  if (left_align) {
    libcrashdiag_builder_append_padding(builder, ' ', pad);
  }
}

static void libcrashdiag_builder_append_tagged_prefix(log_builder* builder,
                                                      const char* component) {
  const char* use_component = component ? component : g_log_component;

  libcrashdiag_builder_append_char(builder, '[');
  libcrashdiag_builder_append_bytes(builder, g_log_tag,
                                    libcrashdiag_cstr_len(g_log_tag));
  libcrashdiag_builder_append_bytes(builder, "][", 2);
  libcrashdiag_builder_append_bytes(builder, use_component,
                                    libcrashdiag_cstr_len(use_component));
  libcrashdiag_builder_append_bytes(builder, "] ", 2);
}

static void libcrashdiag_builder_append_formatted(log_builder* builder,
                                                  const char* format,
                                                  va_list args) {
  const char* cursor = format;

  if (!builder || !format) {
    return;
  }

  while (*cursor != '\0' && builder->len + 1 < sizeof(builder->data)) {
    if (*cursor != '%') {
      libcrashdiag_builder_append_char(builder, *cursor++);
      continue;
    }

    ++cursor;
    if (*cursor == '%') {
      libcrashdiag_builder_append_char(builder, *cursor++);
      continue;
    }

    bool left_align = false;
    bool zero_pad = false;
    int width = 0;
    int precision = -1;
    length_modifier len_mod = LEN_NONE;
    char spec;

    while (*cursor == '-' || *cursor == '0') {
      if (*cursor == '-') {
        left_align = true;
      } else if (*cursor == '0') {
        zero_pad = true;
      }
      ++cursor;
    }
    if (left_align) {
      zero_pad = false;
    }

    if (*cursor == '*') {
      width = va_arg(args, int);
      ++cursor;
      if (width < 0) {
        left_align = true;
        zero_pad = false;
        width = -width;
      }
    } else {
      while (libcrashdiag_is_digit(*cursor)) {
        width = (width * 10) + (*cursor - '0');
        ++cursor;
      }
    }

    if (*cursor == '.') {
      ++cursor;
      if (*cursor == '*') {
        precision = va_arg(args, int);
        ++cursor;
      } else {
        precision = 0;
        while (libcrashdiag_is_digit(*cursor)) {
          precision = (precision * 10) + (*cursor - '0');
          ++cursor;
        }
      }
      if (precision < 0) {
        precision = -1;
      }
      zero_pad = false;
    }

    if (*cursor == 'l' && *(cursor + 1) == 'l') {
      len_mod = LEN_LL;
      cursor += 2;
    } else if (*cursor == 'l') {
      len_mod = LEN_L;
      ++cursor;
    } else if (*cursor == 'z') {
      len_mod = LEN_Z;
      ++cursor;
    }

    spec = *cursor;
    if (spec == '\0') {
      break;
    }
    ++cursor;

    switch (spec) {
      case 's':
        libcrashdiag_builder_append_string(builder, va_arg(args, const char*),
                                           width, precision, left_align);
        break;
      case 'd':
      case 'i':
        if (len_mod == LEN_LL) {
          libcrashdiag_builder_append_signed(builder, va_arg(args, long long),
                                             width, left_align, zero_pad);
        } else if (len_mod == LEN_L) {
          libcrashdiag_builder_append_signed(builder,
                                             (long long)va_arg(args, long),
                                             width, left_align, zero_pad);
        } else if (len_mod == LEN_Z) {
          libcrashdiag_builder_append_signed(builder,
                                             (long long)va_arg(args, ssize_t),
                                             width, left_align, zero_pad);
        } else {
          libcrashdiag_builder_append_signed(builder,
                                             (long long)va_arg(args, int),
                                             width, left_align, zero_pad);
        }
        break;
      case 'u':
        if (len_mod == LEN_Z) {
          libcrashdiag_builder_append_unsigned(
              builder, (unsigned long long)va_arg(args, size_t), 10, false,
              width, left_align, zero_pad);
        } else if (len_mod == LEN_L) {
          libcrashdiag_builder_append_unsigned(
              builder, (unsigned long long)va_arg(args, unsigned long), 10,
              false, width, left_align, zero_pad);
        } else if (len_mod == LEN_LL) {
          libcrashdiag_builder_append_unsigned(
              builder, va_arg(args, unsigned long long), 10, false, width,
              left_align, zero_pad);
        } else {
          libcrashdiag_builder_append_unsigned(
              builder, (unsigned long long)va_arg(args, unsigned int), 10,
              false, width, left_align, zero_pad);
        }
        break;
      case 'x':
      case 'X':
        if (len_mod == LEN_Z) {
          libcrashdiag_builder_append_unsigned(
              builder, (unsigned long long)va_arg(args, size_t), 16,
              spec == 'X', width, left_align, zero_pad);
        } else if (len_mod == LEN_L) {
          libcrashdiag_builder_append_unsigned(
              builder, (unsigned long long)va_arg(args, unsigned long), 16,
              spec == 'X', width, left_align, zero_pad);
        } else if (len_mod == LEN_LL) {
          libcrashdiag_builder_append_unsigned(
              builder, va_arg(args, unsigned long long), 16, spec == 'X', width,
              left_align, zero_pad);
        } else {
          libcrashdiag_builder_append_unsigned(
              builder, (unsigned long long)va_arg(args, unsigned int), 16,
              spec == 'X', width, left_align, zero_pad);
        }
        break;
      case 'c':
        libcrashdiag_builder_append_char(builder, (char)va_arg(args, int));
        break;
      case 'p': {
        uintptr_t ptr_value = (uintptr_t)va_arg(args, void*);
        int pointer_width = width;
        if (pointer_width <= 0) {
          pointer_width = (int)(sizeof(uintptr_t) * 2U);
        }
        libcrashdiag_builder_append_bytes(builder, "0x", 2);
        libcrashdiag_builder_append_unsigned(
            builder, (unsigned long long)ptr_value, 16, false, pointer_width,
            left_align, zero_pad);
        break;
      }
      default:
        libcrashdiag_builder_append_char(builder, '%');
        libcrashdiag_builder_append_char(builder, spec);
        break;
    }
  }
}

void libcrashdiag_log_vwrite_plain(const char* format, va_list args) {
  log_builder builder;
  va_list copied;

  if (!format) {
    format = "<null>";
  }

  builder.len = 0;
  va_copy(copied, args);
  libcrashdiag_builder_append_formatted(&builder, format, copied);
  va_end(copied);

  if (builder.len == 0) {
    return;
  }

  libcrashdiag_log_write_raw(builder.data, builder.len);
}

void libcrashdiag_log_vwrite_tagged(const char* component, const char* format,
                                    va_list args) {
  log_builder builder;
  va_list copied;

  if (!format) {
    format = "<null>";
  }

  builder.len = 0;
  libcrashdiag_builder_append_tagged_prefix(&builder, component);

  va_copy(copied, args);
  libcrashdiag_builder_append_formatted(&builder, format, copied);
  va_end(copied);

  if (builder.len == 0) {
    return;
  }

  libcrashdiag_log_write_raw(builder.data, builder.len);
}

void libcrashdiag_log_write_tagged(const char* component, const char* format,
                                   ...) {
  va_list args;

  va_start(args, format);
  libcrashdiag_log_vwrite_tagged(component, format, args);
  va_end(args);
}
