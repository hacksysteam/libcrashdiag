# libcrashdiag

Signal-safe crash diagnostics library for Linux and Android. Resolves program
counters to module, symbol, and demangled name entirely from a signal handler —
no heap allocation, no `dladdr`, no initialization step.

## Features

- **Signal-safe symbolization** — resolves PC to module path, symbol name, and
  demangled name without leaving async-signal-safe context
- **Zero heap allocation** — no `malloc`, `dladdr`, `fopen`, `sscanf`, or any
  function that takes locks
- **ELF symbol lookup** — `pread`-based section scanning for both ELF32 and
  ELF64 binaries
- **Built-in demangling** — Itanium C++ (`_Z...`) and Rust v0 (`_R...`) symbol
  demangling with stack buffers only
- **Module resolution** — `/proc/self/maps` parsing with manual hex conversion,
  no libc string functions
- **Register snapshots** — aarch64, arm32, x86\_64, i386, mips/mips64, ppc/ppc64
- **Crash signal handling** — configurable fatal and on-demand signal handlers
  with alternate stack support
- **Signal-safe logging** — formatted output without `printf` or `snprintf`
- **C ABI** — single public header usable from both C and C++ consumers
- **No global mutable state** — beyond log configuration; every symbolization
  call is self-contained

## Quick start

```c
#include <libcrashdiag/libcrashdiag.h>

libcrashdiag_frame frame;
if (libcrashdiag_symbolize((uintptr_t)pc, &frame)) {
    // frame.module_path, frame.module_offset
    // frame.symbol_name, frame.symbol_offset  (if frame.have_symbol)
    // frame.demangled_name                    (if frame.have_demangled)
}
```

## API

Single public header: [`include/libcrashdiag/libcrashdiag.h`](include/libcrashdiag/libcrashdiag.h)

### Symbolization

```c
// Symbolize a single program counter.
bool libcrashdiag_symbolize(uintptr_t pc, libcrashdiag_frame* out);

// Symbolize a known module+offset pair (e.g. from a remote crash report).
bool libcrashdiag_symbolize_module_offset(const char* module_path,
                                          uintptr_t module_offset,
                                          libcrashdiag_frame* out);

// Batch-symbolize an array of program counters.
size_t libcrashdiag_symbolize_backtrace(const uintptr_t* pcs, size_t pcs_count,
                                        libcrashdiag_frame* frames,
                                        size_t frames_capacity);
```

### Demangling

```c
// Demangle Itanium C++ or Rust v0 symbols. Stack buffers only.
bool libcrashdiag_demangle(const char* mangled, char* out, size_t out_size);
```

### Register capture

```c
// Extract register snapshot from a ucontext (signal handler context).
bool libcrashdiag_capture_register_snapshot(void* ucontext,
                                            libcrashdiag_register_snapshot* out);

// Collect backtrace PCs by walking the frame pointer chain from a ucontext.
size_t libcrashdiag_collect_backtrace_from_ucontext(void* ucontext,
                                                    uintptr_t* pcs,
                                                    size_t pcs_capacity,
                                                    uintptr_t max_frame_chain_span);
```

### Signal handling

```c
// Install fatal and/or on-demand signal handlers with optional alternate stack.
bool libcrashdiag_install_signal_handlers(
    const libcrashdiag_signal_handler_config* config,
    libcrashdiag_signal_handler_state* state);

// Restore previously saved signal handlers.
bool libcrashdiag_restore_signal_handlers(
    const libcrashdiag_signal_handler_state* state);
```

### Crash output

```c
// Log a formatted signal summary, register dump, or symbolized backtrace frame.
void libcrashdiag_log_signal_summary(int signal_number, int signal_code,
                                     uintptr_t fault_address);
void libcrashdiag_log_registers(const libcrashdiag_register_snapshot* snapshot);
void libcrashdiag_log_frame_symbolized(size_t frame_index,
                                       const libcrashdiag_frame* frame);
```

All output functions use the built-in signal-safe formatter. Configure the log
destination with `libcrashdiag_log_init()` before installing signal handlers;
runtime reconfiguration is not synchronized.

## Building

### Make (recommended)

```bash
make build    # build static library and tests
make test     # run tests
make format   # clang-format all sources
make lint     # clang-tidy all sources
make clean    # remove build directory
```

### CMake

```bash
cmake -S . -B build -DLIBCRASHDIAG_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

When included from another CMake project via `add_subdirectory()`, tests are
disabled by default.

## Integration

Add libcrashdiag as a git submodule:

```bash
git submodule add <repo-url> third_party/libcrashdiag
```

Then in your `CMakeLists.txt`:

```cmake
add_subdirectory(third_party/libcrashdiag)
target_link_libraries(your_target PRIVATE libcrashdiag::libcrashdiag)
```

## Requirements

- CMake 3.22+
- C11 compiler
- C++17 compiler (for the demangler)
- Linux or Android target (uses `/proc/self/maps`, ELF, `pread`)

## Tests

| Test | What it validates |
|------|-------------------|
| `signal_test` | Real crash path: installs SIGSEGV handler, triggers null deref, symbolizes from handler, verifies result over pipe |
| `symbolize_test` | Symbolization of live function addresses and module+offset lookups |
| `stack_scan_test` | Frame pointer chain walking from ucontext |
| `maps_parser_test` | `/proc/self/maps` parsing edge cases including duplicate mappings |
| `elf_scanner_test` | ELF32 and ELF64 symbol table scanning with synthetic fixtures |
| `demangle_test` | Itanium C++ and Rust v0 demangling |
| `format_test` | Crash output formatter: signal summary, register groups, frame lines |
| `frame_output_test` | Frame output formatting for plain and symbolized frames |
| `nm_lint_test` | Scans `libcrashdiag.a` for forbidden symbols (`dladdr`, `malloc`, `fopen`, `printf`, `__cxa_demangle`) to mechanically verify signal safety |

## Upstream vendored code

Demangler derived from [Abseil](https://github.com/abseil/abseil-cpp)
(`absl/debugging/internal/`), Apache 2.0 licensed.

Imported files: `demangle.cc`, `demangle.h`, `demangle_rust.cc`,
`demangle_rust.h`, `decode_rust_punycode.cc`, `decode_rust_punycode.h`,
`bounded_utf8_length_sequence.h`, `utf8_for_code_point.cc`,
`utf8_for_code_point.h`.

Local modifications:
- Removed Abseil dependency chain; replaced with local includes
- Re-namespaced to `libdemangle::debugging_internal`
- Removed `DemangleString`/`__cxa_demangle` allocator-based helpers
- Added C API bridge (`demangle_dispatch.cc`) exposing `libcrashdiag_demangle`

## License

[Apache License 2.0](LICENSE)
