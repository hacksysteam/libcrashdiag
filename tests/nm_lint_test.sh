#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <library-path>" >&2
  exit 2
fi

LIB_PATH="$1"
if [[ ! -f "$LIB_PATH" ]]; then
  echo "nm_lint_test: missing library: $LIB_PATH" >&2
  exit 3
fi

NM_BIN="${NM:-}"
if [[ -z "$NM_BIN" ]]; then
  if command -v llvm-nm >/dev/null 2>&1; then
    NM_BIN="llvm-nm"
  else
    NM_BIN="nm"
  fi
fi

UNDEFINED_SYMBOLS="$("$NM_BIN" -u "$LIB_PATH" | awk '{print $NF}' | sed 's/@.*$//' | sort -u)"

FORBIDDEN='^(dladdr|dlopen|malloc|calloc|realloc|free|__cxa_demangle|fopen|fprintf|printf|sscanf|snprintf|vsnprintf|_Unwind_Resume|__gxx_personality_v0|__cxa_begin_catch|__dynamic_cast|open|open64|openat|__open_2|__openat_2|close|read|pread|pread64)$'

if grep -E "$FORBIDDEN" <<<"$UNDEFINED_SYMBOLS" >/dev/null; then
  echo "nm_lint_test: forbidden symbols detected in $LIB_PATH" >&2
  grep -E "$FORBIDDEN" <<<"$UNDEFINED_SYMBOLS" >&2 || true
  exit 1
fi

DEFINED_SYMBOLS="$("$NM_BIN" -g --defined-only "$LIB_PATH" | awk '{print $NF}')"
REQUIRED_SYMBOLS=(
  "libcrashdiag_symbolize"
  "libcrashdiag_demangle"
  "libcrashdiag_log_signal_summary"
  "libcrashdiag_install_signal_handlers"
  "libcrashdiag_capture_register_snapshot"
)

for symbol in "${REQUIRED_SYMBOLS[@]}"; do
  if ! grep -Fx "$symbol" <<<"$DEFINED_SYMBOLS" >/dev/null; then
    echo "nm_lint_test: required symbol missing: $symbol" >&2
    exit 1
  fi
done

echo "nm_lint_test: OK"
