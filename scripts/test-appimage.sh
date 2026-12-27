#!/usr/bin/env bash
# Tries an AppImage on several distributions, in Docker, all at the same time:
#   scripts/test-appimage.sh build/dist/coro-ldap-browser-<version>-x86_64.AppImage
# On each: it draws its window offscreen, then signs in to the slapd of
# tests/run_test_server.sh with a Kerberos ticket, and says whose Kerberos library it used.
# The containers get only what any desktop has: fontconfig, freetype and the system CAs;
# debian:12 also gets the system's Kerberos library (the dnf ones come with it).
set -euo pipefail

app="$(realpath "$1")"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -z "${BROWSER_TEST_KRB5_PRINCIPAL:-}" ]]; then
	mkdir -p "$repo/build"
	BROWSER_TEST_LARGE=0 exec "$repo/tests/run_test_server.sh" "$repo/scripts/test-appimage.sh" "$app"
fi
server="$(dirname "$KRB5_CONFIG")"
logs="$(mktemp -d)"
trap 'rm -rf "$logs"' EXIT

cat > "$logs/check.sh" <<'CHECK'
set -e
/app --appimage-extract-and-run --screenshot /tmp/shot.ppm --scene welcome
test -s /tmp/shot.ppm
LD_DEBUG=files LD_DEBUG_OUTPUT=/tmp/ld /app --appimage-extract-and-run "ldaps://localhost:$BROWSER_TEST_TLS_PORT" \
	--ca "$BROWSER_TEST_CA" -Y GSSAPI -b ou=people,dc=example,dc=org --dump > /tmp/dump
grep -q 'uid=jdoe' /tmp/dump
if grep -hq 'calling init: .*/usr/lib/krb5/libgssapi_krb5' /tmp/ld.*; then
	echo 'KERBEROS bundled'
elif grep -hq 'calling init: .*/libgssapi_krb5' /tmp/ld.*; then
	echo 'KERBEROS system'
fi
CHECK

apt='export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq libfontconfig1 ca-certificates'
dnf='dnf install -y -q fontconfig ca-certificates krb5-libs'
declare -A setup=(
	[ubuntu:20.04]="$apt" [ubuntu:24.04]="$apt" [debian:12]="$apt libgssapi-krb5-2"
	[rockylinux:8]="$dnf" [fedora:latest]="$dnf"
)
declare -A library=(
	[ubuntu:20.04]=bundled [ubuntu:24.04]=bundled [debian:12]=system
	[rockylinux:8]=system [fedora:latest]=system
)
declare -A pids=()
for image in "${!setup[@]}"; do
	timeout 300 docker run --rm --network host -v "$app:/app:ro" -v "$server:$server:ro" -v "$logs/check.sh:/check.sh:ro" \
		-e KRB5_CONFIG -e KRB5CCNAME -e BROWSER_TEST_TLS_PORT -e BROWSER_TEST_CA \
		"$image" sh -c "{ ${setup[$image]}; } && sh /check.sh" > "$logs/${image//[:\/]/_}" 2>&1 &
	pids[$image]=$!
done

failed=0
for image in "${!pids[@]}"; do
	log="$logs/${image//[:\/]/_}"
	if wait "${pids[$image]}" && grep -qx "KERBEROS ${library[$image]}" "$log"; then
		echo "ok      $image (Kerberos library: ${library[$image]})"
	else
		echo "FAILED  $image (expected the ${library[$image]} Kerberos library)"
		tail -n 40 "$log"
		failed=1
	fi
done
exit "$failed"
