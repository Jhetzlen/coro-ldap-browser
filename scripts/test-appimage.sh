#!/usr/bin/env bash
# Starts an AppImage offscreen on several distributions, in Docker, all at the same time:
#   scripts/test-appimage.sh build/dist/coro-ldap-browser-<version>-x86_64.AppImage
# The containers get only what any desktop has: fontconfig, freetype and the system CAs.
set -euo pipefail

app="$(realpath "$1")"
logs="$(mktemp -d)"
trap 'rm -rf "$logs"' EXIT

check='/app --appimage-extract-and-run --screenshot /tmp/shot.ppm --scene welcome && test -s /tmp/shot.ppm'
apt='export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq libfontconfig1 ca-certificates'
dnf='dnf install -y -q fontconfig ca-certificates'

declare -A setup=(
	[ubuntu:20.04]="$apt" [ubuntu:24.04]="$apt" [debian:12]="$apt"
	[rockylinux:8]="$dnf" [fedora:latest]="$dnf"
)
declare -A pids=()
for image in "${!setup[@]}"; do
	timeout 300 docker run --rm -v "$app:/app:ro" "$image" sh -c "{ ${setup[$image]}; } && $check" \
		> "$logs/${image//[:\/]/_}" 2>&1 &
	pids[$image]=$!
done

failed=0
for image in "${!pids[@]}"; do
	if wait "${pids[$image]}"; then
		echo "ok      $image"
	else
		echo "FAILED  $image"
		cat "$logs/${image//[:\/]/_}"
		failed=1
	fi
done
exit "$failed"
