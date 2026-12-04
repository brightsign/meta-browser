SUMMARY = "Crubit C++/Rust interop tools needed to build Chromium"
DESCRIPTION = "cc_bindings_from_rs and rs_bindings_from_cc from Crubit. \
Since version 158, Chromium requires Crubit. When Chromium is built with a \
custom Rust toolchain (rust_sysroot_absolute), the Crubit tools have to be \
built from the same compiler sources as that rustc, and passed in with the \
rust_crubit_root GN argument (see chromium-gn.inc)."
HOMEPAGE = "https://github.com/google/crubit"
# scarthgap's license parser has no SPDX "WITH"/"AND" operators.
LICENSE = "Apache-2.0-with-LLVM-exception & Apache-2.0"
LIC_FILES_CHKSUM = " \
    file://LICENSE;md5=f862fc5a1601381346b3f4a7d45962e1 \
    file://${ABSL_S}/LICENSE;md5=df52c6edb7adc22e533b2bacc3bd3915 \
"

ABSL_S = "${WORKDIR}/abseil-cpp"

# Abseil has no "name=" on purpose: cargo_common.bbclass adds a Cargo [patch]
# for every git SRC_URI entry with both "name" and "destsuffix", but Abseil is
# not a Rust crate. Its SRCREV is therefore SRCREV_default.
SRC_URI = " \
    git://github.com/google/crubit.git;protocol=https;branch=main;name=crubit \
    git://github.com/abseil/abseil-cpp.git;protocol=https;branch=lts_2026_05_26;destsuffix=abseil-cpp \
    file://0001-rs_bindings_from_cc-Build-with-LLVM-23.patch \
    file://0001-abseil-Include-immintrin.h-instead-of-bmi2intrin.h.patch;patchdir=${ABSL_S} \
"
# The Abseil patch is needed when the build compiler targets BMI2 (for
# example -march=x86-64-v3 in BUILD_OPTIMIZATION): Abseil then includes
# <bmi2intrin.h> directly, which clang 23 and GCC 16 reject. Drop it once
# the pinned Abseil contains upstream d851fdd768.
# Must match CRUBIT_REVISION in Chromium's tools/rust/update_rust.py;
# chromium-gn.inc checks this before configuring Chromium.
SRCREV_crubit = "6ce4ac2e07631f21f2d9699499d98793380492b9"
# Abseil 20260526.0, the version pinned in Crubit's MODULE.bazel.
SRCREV_default = "5650e9cf76d3be4318d5fa3af38ee483ddfd5e4a"
SRCREV_FORMAT = "crubit"
PV = "0+git"
S = "${WORKDIR}/git"

require ${BPN}-crates.inc

inherit cargo cargo-update-recipe-crates native

DEPENDS += "clang-native cmake-native ninja-native"

# Crubit's C++ code uses Clang extensions (e.g. _Nonnull), so GCC cannot
# build it. (meta-clang's clang.bbclass sets TOOLCHAIN:class-native to
# "gcc", so override that rather than TOOLCHAIN.)
TOOLCHAIN:class-native = "clang"
# Cargo's cc crate compiles through the build-rust-cc/cxx wrappers, which use
# BUILD_CC/BUILD_CXX; meta-clang does not switch those (chromium-gn.inc does
# the same).
BUILD_CC:toolchain-clang = "clang"
BUILD_CXX:toolchain-clang = "clang++"

# cc_bindings_from_rs uses rustc_private crates (rust-native's rustc-dev
# component, see rust_%.bbappend), which a stable rustc only allows with
# RUSTC_BOOTSTRAP.
export RUSTC_BOOTSTRAP = "1"

# rs_bindings_from_cc picks Clang APIs by LLVM commit date (see
# rs_bindings_from_cc/clang_compat_macros.h). For Clang 23.1:
# ASTContext::getRawCommentNoCache exists (>= 20260527), while
# FunctionDecl::getDefaultedFunctionKind (>= 20260818) does not.
CRUBIT_LLVM_DEV_DATE ?= "20260527"
# The cc crate reads HOST_CXXFLAGS, which cargo_common.bbclass sets from
# BUILD_CXXFLAGS when it runs cargo.
BUILD_CXXFLAGS:append = " -DCRUBIT_LLVM_DEV_DATE=${CRUBIT_LLVM_DEV_DATE}"

CARGO_BUILD_FLAGS += "-p cc_bindings_from_rs -p rs_bindings_from_cc"

ABSL_BUILDDIR = "${WORKDIR}/abseil-build"
ABSL_INSTALLDIR = "${WORKDIR}/abseil-install"
CLANG_LIBDIR = "${WORKDIR}/clang-static-libs"

do_compile:prepend() {
	# Crubit links every static library it finds in ABSL_LIB_STATIC_PATH and
	# CLANG_LIB_STATIC_PATH (except clangd, clang-tidy and lld), so each must
	# point at a directory holding only those libraries.
	#
	# Abseil: build a static Abseil of its own (as Chromium's
	# tools/rust/build_crubit.py does) rather than using a shared
	# abseil-cpp-native.
	cmake -S ${ABSL_S} -B ${ABSL_BUILDDIR} -G Ninja \
		-DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_INSTALL_PREFIX=${ABSL_INSTALLDIR} \
		-DCMAKE_INSTALL_LIBDIR=lib \
		-DCMAKE_CXX_STANDARD=20 \
		-DCMAKE_CXX_STANDARD_REQUIRED=ON \
		-DABSL_PROPAGATE_CXX_STD=ON \
		-DBUILD_SHARED_LIBS=OFF \
		-DCMAKE_POSITION_INDEPENDENT_CODE=ON
	ninja -C ${ABSL_BUILDDIR} ${PARALLEL_MAKE} install

	# Clang/LLVM: the native sysroot also holds unrelated static libraries
	# (e.g. libc++.a from libcxx-native), so link in only clang-native's.
	rm -rf ${CLANG_LIBDIR}
	install -d ${CLANG_LIBDIR}
	# Hard links: Crubit skips symlinks when it looks for libraries. LLVM
	# also needs zstd (Crubit itself only adds zlib).
	ln ${STAGING_LIBDIR_NATIVE}/libclang*.a ${STAGING_LIBDIR_NATIVE}/libLLVM*.a \
		${STAGING_LIBDIR_NATIVE}/libzstd.a ${CLANG_LIBDIR}/

	# Settings read by Crubit's cargo build scripts (cargo/build/*.rs).
	export CLANG_INCLUDE_PATH="${STAGING_INCDIR_NATIVE}"
	export CLANG_LIB_STATIC_PATH="${CLANG_LIBDIR}"
	export ABSL_INCLUDE_PATH="${ABSL_INSTALLDIR}/include"
	export ABSL_LIB_STATIC_PATH="${ABSL_INSTALLDIR}/lib"
}

do_install:append() {
	# Lets chromium-gn.inc check that these tools match Chromium's
	# CRUBIT_REVISION.
	install -d ${D}${datadir}/crubit
	echo "${SRCREV_crubit}" > ${D}${datadir}/crubit/REVISION
}
