#!/usr/bin/env bash
# Kept for existing callers: verifies the current Linux RID (glibc or musl). See native/verify-unix.sh.
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/verify-unix.sh" "$@"