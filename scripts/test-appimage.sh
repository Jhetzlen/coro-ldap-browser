#!/usr/bin/env bash
# Starts an AppImage offscreen on several distributions, in Docker:
#   scripts/test-appimage.sh build/dist/coro-ldap-browser-<version>-x86_64.AppImage
# The containers get only what any desktop has: fontconfig, freetype and the system CAs.
set -euo pipefail

app="$(realpath "$1")"
check='/app --appimage-extract-and-run --screenshot /tmp/shot.ppm --scene welcome && test -s /tmp/shot.ppm'
apt='export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq libfontconfig1 ca-certificates'
run() {
	printf '==> %s\n' "$1"
	docker run --rm -v "$app:/app:ro" "$1" sh -c "{ $2; } > /tmp/setup.log 2>&1 || { cat /tmp/setup.log; exit 1; }; $check"
}
run ubuntu:20.04 "$apt"
run ubuntu:24.04 "$apt"
run debian:12 "$apt"
run rockylinux:8 'dnf install -y -q fontconfig ca-certificates'
run fedora:latest 'dnf install -y -q fontconfig ca-certificates'
echo 'starts on all of them'
