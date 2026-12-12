# Makefile for the Argon2id / EPC benchmark manifests.
# Derived from the project's Phase 3b Makefile (abspath venv fix retained).
#
# One manifest per experimental arm, named by TAG:
#   make TAG=direct
#   make SGX=1 TAG=static-4G ENCLAVE_SIZE=4G EDMM=0
#   make SGX=1 TAG=edmm-default ENCLAVE_SIZE=default EDMM=1
# Invoke with:  gramine-direct bench-<TAG> /bench_kdf.py --m ...
#               gramine-sgx    bench-<TAG> /bench_kdf.py --m ...
#
# Anti-stale-build guard: every setting that changes the manifest is written
# to a stamp file (.cfg-<TAG>); the manifest depends on it, so changing a
# variable with an unchanged TAG still rebuilds. The stamp includes a hash of
# `pip freeze`, so changing the venv's packages also forces a re-render.
#
# 2026-12-04 fix (Class 8): the bytecode purge now runs BEFORE gramine-manifest.
# The installed Gramine hashes sgx.trusted_files when it RENDERS the manifest
# (the rendered bench-direct.manifest already carries a sha256 per file,
# including 495 .pyc files of pip in venv/), so purging only before signing,
# as before, was too late: MRENCLAVE still covered mtime-bearing .pyc headers.

TAG ?= default
NAME := bench-$(TAG)

ARCH_LIBDIR ?= /lib/$(shell $(CC) -dumpmachine)

ifeq ($(DEBUG),1)
GRAMINE_LOG_LEVEL = debug
else
GRAMINE_LOG_LEVEL = error
endif

RA_TYPE      ?= none
ENCLAVE_SIZE ?= default
MAX_THREADS  ?= 32
EDMM         ?= 0
SGX_DEBUG    ?= 1
ENABLE_STATS ?= 0
PREHEAT      ?= 0
NO_ASLR      ?= 0
SGX_SIGNER_KEY ?= $(HOME)/.config/gramine/enclave-key.pem

# Do NOT realpath: the venv python3 is a symlink and resolving it silently
# drops the venv's site-packages (Phase 2 issue 1).
VENV_PYTHON := $(abspath venv/bin/python3)
VENV_DIR    := $(abspath venv)
PY_VER      := $(shell $(VENV_PYTHON) -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null)
# Fail loudly: an empty PY_VER would silently produce a wrong PYTHONPATH.
ifeq ($(strip $(PY_VER)),)
$(error cannot run $(VENV_PYTHON); create the venv first: python3 -m venv venv && venv/bin/pip install --no-compile --only-binary=:all: --require-hashes -r requirements-bench.txt)
endif
PIP_HASH    := $(shell PYTHONDONTWRITEBYTECODE=1 $(VENV_PYTHON) -m pip freeze --all 2>/dev/null | sha256sum | cut -c1-16)

# No bytecode may be written during the build: .pyc headers embed source
# mtime and enter sgx.trusted_files.
export PYTHONDONTWRITEBYTECODE := 1

CFG := tag=$(TAG) log=$(GRAMINE_LOG_LEVEL) ra=$(RA_TYPE) enc=$(ENCLAVE_SIZE) \
       thr=$(MAX_THREADS) edmm=$(EDMM) dbg=$(SGX_DEBUG) stats=$(ENABLE_STATS) \
       preheat=$(PREHEAT) noaslr=$(NO_ASLR) py=$(PY_VER) arch=$(ARCH_LIBDIR) pip=$(PIP_HASH)

# Remove every bytecode cache that a trusted directory could contain.
define PURGE_PYC
	find . $(VENV_DIR) -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
	find . $(VENV_DIR) -name '*.pyc' -delete 2>/dev/null || true
endef

.PHONY: all
all: $(NAME).manifest
ifeq ($(SGX),1)
all: $(NAME).manifest.sgx
endif

.PHONY: FORCE
FORCE:

.cfg-$(TAG): FORCE
	@echo '$(CFG)' | cmp -s - $@ || echo '$(CFG)' > $@

$(NAME).manifest: bench.manifest.template bench_kdf.py .cfg-$(TAG)
	$(PURGE_PYC)
	gramine-manifest \
		-Dlog_level=$(GRAMINE_LOG_LEVEL) \
		-Darch_libdir=$(ARCH_LIBDIR) \
		-Dentrypoint=$(VENV_PYTHON) \
		-Dvenv_dir=$(VENV_DIR) \
		-Dpy_ver=$(PY_VER) \
		-Dra_type=$(RA_TYPE) \
		-Denclave_size=$(ENCLAVE_SIZE) \
		-Dmax_threads=$(MAX_THREADS) \
		-Dedmm=$(EDMM) \
		-Dsgx_debug=$(SGX_DEBUG) \
		-Denable_stats=$(ENABLE_STATS) \
		-Dpreheat=$(PREHEAT) \
		-Ddisable_aslr=$(NO_ASLR) \
		$< >$@
	@# Class 8 guard. .pyc under /usr/lib/python3.x come from dpkg and are fixed
	@# per package version; .pyc under the venv are not, so they fail the build.
	@if grep -q 'file:$(VENV_DIR)/[^"]*\.pyc"' $@; then \
		echo "ERROR: $@ hashes .pyc files from the venv (Class 8):" >&2; \
		grep -o 'file:$(VENV_DIR)/[^"]*\.pyc' $@ | head -3 >&2; \
		rm -f $@; exit 1; \
	fi

$(NAME).manifest.sgx $(NAME).sig &: $(NAME).manifest
	gramine-sgx-sign \
		--key $(SGX_SIGNER_KEY) \
		--manifest $< \
		--output $<.sgx

.PHONY: clean
clean:
	$(RM) bench-*.manifest bench-*.manifest.sgx bench-*.sig .cfg-*
	$(RM) -r __pycache__

.PHONY: distclean
distclean: clean
