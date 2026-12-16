#!/usr/bin/env bash
# Prints the .NET runtime identifier of the current Unix host: linux-x64, linux-arm64, linux-musl-x64,
# linux-musl-arm64, osx-x64 or osx-arm64. Fails on anything else rather than guessing.
set -euo pipefail
case "$(uname -m)" in
  x86_64|amd64) arch=x64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
case "$(uname -s)" in
  Darwin) echo "osx-$arch" ;;
  Linux)
    if [ -f /etc/alpine-release ] || (ldd --version 2>&1 || true) | grep -qi musl; then
      echo "linux-musl-$arch"
    else
      echo "linux-$arch"
    fi ;;
  *) echo "unsupported OS: $(uname -s)" >&2; exit 1 ;;
esac