# Employee security audit — build & run
# Usage:
#   make build          # debug build
#   make release        # optimized binary → target/release/employee-security-audit
#   make run            # cargo run (debug) with CONFIG
#   make run-release    # run release binary
# Override config: make run CONFIG=config.quicktest.toml
# Extra CLI flags:   make run RUN_ARGS="--skip-files"

.PHONY: help build release run run-release test clean fmt clippy

CARGO          ?= cargo
CONFIG         ?= config.toml
RUN_ARGS       ?=
RELEASE_BINARY := target/release/employee-security-audit

.DEFAULT_GOAL := help

help:
	@echo "Targets:"
	@echo "  make build         - cargo build (debug)"
	@echo "  make release       - cargo build --release"
	@echo "  make run             CONFIG=$(CONFIG)  - cargo run -- --config \$$(CONFIG) \$$(RUN_ARGS)"
	@echo "  make run-release     CONFIG=$(CONFIG)  - run \`$(RELEASE_BINARY)\`"
	@echo "  make test          - cargo test"
	@echo "  make clean         - cargo clean"
	@echo "  make fmt           - cargo fmt"
	@echo "  make clippy        - cargo clippy --all-targets"

build:
	$(CARGO) build

release:
	$(CARGO) build --release

run: build
	$(CARGO) run -- --config $(CONFIG) $(RUN_ARGS)

run-release: release
	$(RELEASE_BINARY) --config $(CONFIG) $(RUN_ARGS)

test:
	$(CARGO) test

clean:
	$(CARGO) clean

fmt:
	$(CARGO) fmt

clippy:
	$(CARGO) clippy --all-targets
