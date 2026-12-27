#!/usr/bin/env bash
# Builds a Release coro-ldap-browser and packages it as one AppImage:
#   scripts/package-linux.sh [--test]
# Needs pixi (https://pixi.sh); the compiler, Rust and every library come from
# packaging/linux/pixi.lock. --test also builds the tests and runs them against a
# throwaway slapd in Docker (tests/run_test_server.sh) before packaging.
# Output: build/dist/coro-ldap-browser-<version>-x86_64.AppImage
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "${PIXI_PROJECT_NAME:-}" != coro-ldap-browser-linux ]]; then
	exec pixi run --locked --manifest-path "$repo/packaging/linux/pixi.toml" "$repo/scripts/package-linux.sh" "$@"
fi

tests=OFF
if [[ "${1:-}" == --test ]]; then
	tests=ON
fi
build="$repo/build/pkg-linux"
dist="$repo/build/dist"
appdir="$build/AppDir"
version="$(sed -nE 's/^project\(\S+ VERSION (\S+).*/\1/p' "$repo/CMakeLists.txt")"
out="$dist/coro-ldap-browser-$version-x86_64.AppImage"
# The AppImage runtime (static: needs no libfuse2 on the user's machine).
runtime_url=https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64
runtime_sha256=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
# The oldest glibc the package may ask for.
glibc_max=2.28

step() { printf '==> %s\n' "$*"; }

step "Configure and build in $build"
# shellcheck disable=SC2086 # CMAKE_ARGS is a list, from conda's compiler activation.
cmake ${CMAKE_ARGS:-} -S "$repo" -B "$build" -G Ninja \
	-DCMAKE_BUILD_TYPE=Release \
	-DCMAKE_PREFIX_PATH="$CONDA_PREFIX" \
	-DBUILD_SHARED_LIBS=OFF \
	-DJHETZ_LDAP_WITH_GSSAPI=ON \
	-DBROWSER_BUILD_TESTS="$tests" \
	-DCMAKE_DISABLE_FIND_PACKAGE_jhetz_ldap=ON \
	-DCMAKE_DISABLE_FIND_PACKAGE_Slint=ON \
	-DCMAKE_DISABLE_FIND_PACKAGE_Catch2=ON
cmake --build "$build"

if [[ "$tests" == ON ]]; then
	step "Tests"
	"$repo/tests/run_test_server.sh" ctest --test-dir "$build" --verbose
fi

step "Collect the files"
rm -rf "$appdir"
mkdir -p "$appdir/usr/bin" "$appdir/usr/lib/cxx" "$appdir/usr/lib/krb5" "$appdir/usr/share/doc/coro-ldap-browser"
install -s --strip-program="${STRIP:-strip}" -m 755 "$build/coro-ldap-browser" "$appdir/usr/bin/"
install -D -m 644 "$repo/packaging/linux/coro-ldap-browser.desktop" -t "$appdir/usr/share/applications"
for size in 16 32 48 64 128 256 512; do
	install -D -m 644 "$repo/assets/icon/coro-ldap-browser-$size.png" \
		"$appdir/usr/share/icons/hicolor/${size}x$size/apps/coro-ldap-browser.png"
done
install -m 644 "$repo/packaging/linux/coro-ldap-browser.desktop" "$appdir/"
install -m 644 "$repo/assets/icon/coro-ldap-browser-256.png" "$appdir/coro-ldap-browser.png"
ln -s coro-ldap-browser.png "$appdir/.DirIcon"

# The system's own, always: glibc, and the desktop libraries that must match its
# configuration, fonts and drivers. Everything else is bundled.
system='^(ld-linux.*|lib(c|m|dl|rt|pthread|resolv|util)\.so.*|lib(fontconfig|freetype|expat|z|X.*|xcb.*|xkbcommon.*|wayland.*|GL.*|EGL.*|drm|gbm)\.so.*)$'
needed() { patchelf --print-needed "$1"; }
declare -A seen=()
queue=("$appdir/usr/bin/coro-ldap-browser")
while ((${#queue[@]})); do
	file="${queue[0]}"
	queue=("${queue[@]:1}")
	for lib in $(needed "$file"); do
		if [[ -n "${seen[$lib]:-}" || "$lib" =~ $system ]]; then
			continue
		fi
		seen[$lib]=1
		dir="$appdir/usr/lib"
		if [[ "$lib" == libstdc++.so* || "$lib" == libgcc_s.so* ]]; then
			dir="$appdir/usr/lib/cxx" # only used when the system's is older: see AppRun
		elif [[ "$lib" =~ ^lib(gssapi_krb5|krb5|k5crypto|krb5support|com_err|keyutils)\.so ]]; then
			dir="$appdir/usr/lib/krb5" # only used when the system has none: see AppRun
		fi
		install -m 755 "$CONDA_PREFIX/lib/$lib" "$dir/$lib"
		"${STRIP:-strip}" --strip-unneeded "$dir/$lib"
		patchelf --set-rpath "\$ORIGIN:\$ORIGIN/.." "$dir/$lib"
		queue+=("$dir/$lib")
	done
done
patchelf --set-rpath "\$ORIGIN/../lib" "$appdir/usr/bin/coro-ldap-browser"

# grep -a: the version names are in the library's string table.
glibcxx="$(grep -ao 'GLIBCXX_3\.4\.[0-9]*' "$appdir/usr/lib/cxx/libstdc++.so.6" | sed 's/.*\.//' | sort -n | tail -n 1)"
sed "s/@GLIBCXX@/$glibcxx/" "$repo/packaging/linux/AppRun" > "$appdir/AppRun"
chmod 755 "$appdir/AppRun"

step "Check the glibc version asked for"
while IFS= read -r file; do
	newest="$({ grep -aoE 'GLIBC_2\.[0-9]+' "$file" || true; } | sed 's/GLIBC_//' | sort -V | tail -n 1)"
	if [[ -n "$newest" && "$(printf '%s\n' "$newest" "$glibc_max" | sort -V | tail -n 1)" != "$glibc_max" ]]; then
		echo "$file needs glibc $newest, more than $glibc_max" >&2
		exit 1
	fi
done < <(find "$appdir/usr/bin" "$appdir/usr/lib" -type f)
find "$appdir/usr/lib" -type f -printf '%f %s\n' | sort

step "Licences of the bundled software"
notices=()
# Each conda package keeps its licence texts in the package cache, named in conda-meta.
for lib in "${!seen[@]}"; do
	meta="$(grep -lE "\"lib/${lib//+/\\+}\"" "$CONDA_PREFIX"/conda-meta/*.json | head -n 1)"
	read -r name licences < <(python -c '
import json, sys
m = json.load(open(sys.argv[1]))
print(m["name"], m["extracted_package_dir"] + "/info/licenses")' "$meta")
	# GCC's runtime libraries have theirs in the environment instead.
	if [[ "$name" == libstdcxx || "$name" == libgcc ]]; then
		licences="$CONDA_PREFIX/share/licenses/gcc-libs"
	fi
	files="$(find "$licences" -type f || true)"
	if [[ -z "$files" ]]; then
		echo "no licence text for $lib ($name): was pixi's package cache removed? Delete packaging/linux/.pixi and run again" >&2
		exit 1
	fi
	while IFS= read -r file; do
		notices+=("$name=$file")
	done <<< "$files"
done
python "$repo/scripts/third-party-notices.py" \
	"$appdir/usr/share/doc/coro-ldap-browser/THIRD-PARTY-NOTICES.txt" "$build" "${notices[@]}"

step "Make $out"
mkdir -p "$dist"
runtime="$build/runtime-x86_64"
if ! sha256sum --status -c <<< "$runtime_sha256  $runtime" 2> /dev/null; then
	curl -fsSL --retry 3 -o "$runtime" "$runtime_url"
	sha256sum -c <<< "$runtime_sha256  $runtime"
fi
rm -f "$out" "$build/app.squashfs"
mksquashfs "$appdir" "$build/app.squashfs" -root-owned -noappend -comp zstd -Xcompression-level 19 -quiet -no-progress
cat "$runtime" "$build/app.squashfs" > "$out"
chmod 755 "$out"

step "Start it (--screenshot)"
rm -f "$build/smoke.ppm"
"$out" --appimage-extract-and-run --screenshot "$build/smoke.ppm" --scene welcome
test -s "$build/smoke.ppm"
ls -lh "$out"
