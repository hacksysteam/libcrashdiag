SHELL := /bin/bash

PROJECT_DIR := $(shell readlink -f ./)
BUILD_DIR := $(PROJECT_DIR)/build
CMAKE ?= cmake
CLANG_FORMAT ?= clang-format
CLANG_TIDY ?= clang-tidy
BUILD_TYPE ?= Release
JOBS ?= $(shell nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)

COMPILE_COMMANDS := $(BUILD_DIR)/compile_commands.json
COMPILE_COMMANDS_INSTALL := $(PROJECT_DIR)/compile_commands.json

SRC_FILES := $(wildcard $(PROJECT_DIR)/src/*.c $(PROJECT_DIR)/src/*.h)
HDR_FILES := $(wildcard $(PROJECT_DIR)/include/libcrashdiag/*.h)
TEST_FILES := $(wildcard $(PROJECT_DIR)/tests/*.cc $(PROJECT_DIR)/tests/*.c)
ALL_SOURCES := $(SRC_FILES) $(HDR_FILES) $(TEST_FILES)

.PHONY: help
help:
	@echo "libcrashdiag Makefile"
	@echo ""
	@echo "Targets:"
	@echo "  build       Build static library and tests"
	@echo "  test        Run tests"
	@echo "  format      Format all sources"
	@echo "  lint        Run clang-tidy on all sources"
	@echo "  clean       Remove build directory"
	@echo "  help        Show this help"

.PHONY: build
build:
	@$(CMAKE) -S $(PROJECT_DIR) -B $(BUILD_DIR) \
		-DCMAKE_BUILD_TYPE=$(BUILD_TYPE) \
		-DLIBCRASHDIAG_BUILD_TESTS=ON \
		-DCMAKE_EXPORT_COMPILE_COMMANDS=ON
	@$(CMAKE) --build $(BUILD_DIR) --parallel $(JOBS)
	@if [ -f "$(COMPILE_COMMANDS)" ]; then install -D -m 0644 -C "$(COMPILE_COMMANDS)" "$(COMPILE_COMMANDS_INSTALL)"; fi

.PHONY: test
test: build
	@ctest --test-dir $(BUILD_DIR) --output-on-failure

.PHONY: format
format:
	@echo "Formatting sources"
	@$(CLANG_FORMAT) -i $(ALL_SOURCES)

.PHONY: lint
lint: build
	@echo "Running clang-tidy"
	@$(CLANG_TIDY) -p $(BUILD_DIR) $(SRC_FILES) $(TEST_FILES)

.PHONY: clean
clean:
	@rm -rf $(BUILD_DIR)
