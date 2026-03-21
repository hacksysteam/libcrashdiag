cmake_minimum_required(VERSION 3.22)

project(libcrashdiag LANGUAGES C CXX)

add_library(
  libcrashdiag STATIC
  src/core.c
  src/context.c
  src/crash_output.c
  src/log.c
  src/maps.c
  src/signals.c
  src/sys_io.c
  src/symbolize.c
  src/demangle/demangle.cc
  src/demangle/demangle_rust.cc
  src/demangle/decode_rust_punycode.cc
  src/demangle/utf8_for_code_point.cc
  src/demangle/demangle_dispatch.cc)

add_library(libcrashdiag::libcrashdiag ALIAS libcrashdiag)

target_include_directories(
  libcrashdiag
  PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
          ${CMAKE_CURRENT_SOURCE_DIR}/src/demangle)

target_compile_features(libcrashdiag PUBLIC c_std_11 cxx_std_17)
target_compile_definitions(libcrashdiag PRIVATE _GNU_SOURCE)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(
    libcrashdiag
    PRIVATE $<$<COMPILE_LANGUAGE:C>:-fno-stack-protector>
            $<$<COMPILE_LANGUAGE:CXX>:-fno-stack-protector>
            $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
            $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>)
endif()

option(LIBCRASHDIAG_BUILD_TESTS "Build libcrashdiag tests"
       ${PROJECT_IS_TOP_LEVEL})

if(LIBCRASHDIAG_BUILD_TESTS)
  target_compile_definitions(libcrashdiag PRIVATE LIBCRASHDIAG_INTERNAL_TESTING)

  include(CTest)
  add_executable(demangle_test tests/demangle_test.c)
  target_compile_definitions(demangle_test PRIVATE _GNU_SOURCE)
  target_link_libraries(demangle_test PRIVATE libcrashdiag)
  target_include_directories(demangle_test
                             PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  add_test(NAME demangle_test COMMAND demangle_test)

  add_executable(elf_scanner_test tests/elf_scanner_test.c)
  target_compile_definitions(elf_scanner_test PRIVATE _GNU_SOURCE)
  target_link_libraries(elf_scanner_test PRIVATE libcrashdiag)
  target_include_directories(
    elf_scanner_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
                             ${CMAKE_CURRENT_SOURCE_DIR}/src)
  add_test(NAME elf_scanner_test COMMAND elf_scanner_test)

  add_executable(format_test tests/format_test.c)
  target_compile_definitions(format_test PRIVATE _GNU_SOURCE)
  target_link_libraries(format_test PRIVATE libcrashdiag)
  target_include_directories(format_test
                             PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  add_test(NAME format_test COMMAND format_test)

  add_executable(frame_output_test tests/frame_output_test.c)
  target_compile_definitions(frame_output_test PRIVATE _GNU_SOURCE)
  target_link_libraries(frame_output_test PRIVATE libcrashdiag)
  target_include_directories(frame_output_test
                             PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  add_test(NAME frame_output_test COMMAND frame_output_test)

  add_executable(maps_parser_test tests/maps_parser_test.c)
  target_compile_definitions(maps_parser_test
                             PRIVATE _GNU_SOURCE LIBCRASHDIAG_INTERNAL_TESTING)
  target_link_libraries(maps_parser_test PRIVATE libcrashdiag)
  target_include_directories(
    maps_parser_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
                             ${CMAKE_CURRENT_SOURCE_DIR}/src)
  add_test(NAME maps_parser_test COMMAND maps_parser_test)

  add_executable(signal_test tests/signal_test.c)
  target_compile_definitions(signal_test PRIVATE _GNU_SOURCE)
  target_link_libraries(signal_test PRIVATE libcrashdiag)
  target_include_directories(signal_test
                             PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  add_test(NAME signal_test COMMAND signal_test)

  add_executable(stack_scan_test tests/stack_scan_test.c)
  target_compile_definitions(stack_scan_test PRIVATE _GNU_SOURCE)
  target_link_libraries(stack_scan_test PRIVATE libcrashdiag)
  target_include_directories(stack_scan_test
                             PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  add_test(NAME stack_scan_test COMMAND stack_scan_test)

  add_executable(symbolize_test tests/symbolize_test.c)
  target_compile_definitions(symbolize_test PRIVATE _GNU_SOURCE)
  target_link_libraries(symbolize_test PRIVATE libcrashdiag)
  target_include_directories(symbolize_test
                             PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  add_test(NAME symbolize_test COMMAND symbolize_test)

  add_test(NAME nm_lint_test
           COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/nm_lint_test.sh
                   $<TARGET_FILE:libcrashdiag>)
endif()
