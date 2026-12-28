#!/usr/bin/env bash
# Checks the code as CI does:
#   scripts/check-code.sh tidy      clang-tidy on every source file (.clang-tidy)
#   scripts/check-code.sh address   the tests under the address and undefined-behaviour sanitizers
#   scripts/check-code.sh thread    the tests under the thread sanitizer
# Needs pixi (https://pixi.sh), as scripts/package-linux.sh does, and Docker for the tests.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
check="${1:-}"
case "$check" in
tidy | address | thread) ;;
*)
	sed -n '2,5s/^# \{0,1\}//p' "${BASH_SOURCE[0]}" >&2
	exit 2
	;;
esac
if [[ "${PIXI_ENVIRONMENT_NAME:-}" != checks ]]; then
	exec pixi run --locked --manifest-path "$repo/packaging/linux/pixi.toml" -e checks "$repo/scripts/check-code.sh" "$@"
fi

build="$repo/build/check-$check"
jobs="$(nproc)"
configure() {
	# shellcheck disable=SC2086 # CMAKE_ARGS is a list, from conda's compiler activation.
	cmake ${CMAKE_ARGS:-} -S "$repo" -B "$build" -G Ninja \
		-DBUILD_SHARED_LIBS=OFF \
		-DJHETZ_LDAP_WITH_GSSAPI=ON \
		-DCMAKE_DISABLE_FIND_PACKAGE_jhetz_ldap=ON \
		-DCMAKE_DISABLE_FIND_PACKAGE_Catch2=ON \
		"$@"
}

if [[ "$check" == tidy ]]; then
	# Slint as published: only its headers and compiler are used here.
	slint_version="$(sed -nE 's/^ *GIT_TAG v(1\.[0-9.]+)$/\1/p' "$repo/CMakeLists.txt" | head -n 1)"
	slint_sha256=fd79df65ab912a27a8877fe1a7d1142f6569d92ac3aa8a35d1e67dfb647d9222
	slint="$build/slint-$slint_version"
	if [[ ! -d "$slint" ]]; then
		mkdir -p "$build"
		curl -fsSL -o "$build/slint.tar.gz" \
			"https://github.com/slint-ui/slint/releases/download/v$slint_version/Slint-cpp-$slint_version-Linux-x86_64.tar.gz"
		echo "$slint_sha256  $build/slint.tar.gz" | sha256sum -c -
		mkdir "$slint.new"
		tar -xzf "$build/slint.tar.gz" -C "$slint.new" --strip-components=1
		mv "$slint.new" "$slint"
	fi
	configure -DCMAKE_BUILD_TYPE=Debug -DBROWSER_BUILD_TESTS=OFF -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
		-DCMAKE_PREFIX_PATH="$slint;$CONDA_PREFIX"
	cmake --build "$build" --target app.h
	# clang takes the C++ library and the old glibc from conda's GCC.
	python3 - "$build" "$repo" << 'PY' > "$build/files"
import json, sys
build, repo = sys.argv[1:]
for c in json.load(open(f"{build}/compile_commands.json")):
    if c["file"].startswith(f"{repo}/src/"):
        print(c["file"])
PY
	xargs -a "$build/files" -P "$jobs" -I{} clang-tidy -p "$build" --quiet \
		--extra-arg="--gcc-toolchain=$CONDA_PREFIX" --extra-arg="--sysroot=$CONDA_BUILD_SYSROOT" \
		--extra-arg=-Wno-unknown-warning-option {}
	echo "clang-tidy: $(wc -l < "$build/files") files, nothing found"
	exit
fi

sanitizers=thread
if [[ "$check" == address ]]; then
	sanitizers=address,undefined
fi
configure -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBROWSER_BUILD_GUI=OFF \
	-DCMAKE_PREFIX_PATH="$CONDA_PREFIX" \
	-DCMAKE_CXX_FLAGS="${CXXFLAGS:-} -fsanitize=$sanitizers -fno-omit-frame-pointer -O1"
cmake --build "$build" --target browser_tests
# Whole stacks for the suppressions: OpenSSL is built without frame pointers.
export ASAN_OPTIONS=detect_leaks=1:fast_unwind_on_malloc=0
export LSAN_OPTIONS="suppressions=$repo/tests/lsan.supp:print_suppressions=0"
export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
export TSAN_OPTIONS="suppressions=$repo/tests/tsan.supp"
"$repo/tests/run_test_server.sh" "$build/browser_tests" --order decl
