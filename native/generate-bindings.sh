#!/usr/bin/env bash
# Regenerates src/IT.HyperDHT.Native/Generated from the pinned upstream headers:
#   - native/hyperdht-cpp/include/hyperdht/hyperdht.h (complete C API)
#   - native/hyperdht-cpp/deps/libuv/include/uv.h (allowlist: only the loop/async API the managed loop thread uses)
# Usage: native/generate-bindings.sh [output-dir]   (default: src/IT.HyperDHT.Native/Generated)
# Requires: dotnet (tool restored from dotnet-tools.json), clang (for its resource directory).
# Bindings are always generated for the linux-x64 data model; per-RID layout is verified by the ABI probe.
# Clang arguments (-a, -rd) must precede the multi-value options (-t, -i, -r), which consume following tokens.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:-$root/src/IT.HyperDHT.Native/Generated}"
header="native/hyperdht-cpp/include/hyperdht/hyperdht.h"
uvinc="native/hyperdht-cpp/deps/libuv/include"
resource_dir="$(clang -print-resource-dir)"

cd "$root"
dotnet tool restore
mkdir -p "$out"
rm -f "$out"/*.cs

dotnet tool run ClangSharpPInvokeGenerator -- \
  -a --target=x86_64-pc-linux-gnu -rd "$resource_dir" \
  -f "$header" -x c -n IT.HyperDHT.Native.Interop -l hyperdht -m HyperDhtNative \
  -o "$out" -c file=multi codegen=latest \
  --traverse "$header"

# UV_EXTERN is defined empty because ClangSharp rejects its visibility attribute (warnings fail the run).
# uv_loop_s is emitted (opaque) by the hyperdht.h pass; uv_handle_s and uv_async_s are declared opaque by hand
# in src/IT.HyperDHT.Native/Interop/LibUvOpaqueTypes.cs because their layouts differ per platform.
dotnet tool run ClangSharpPInvokeGenerator -- \
  -a --target=x86_64-pc-linux-gnu -rd "$resource_dir" -I "$uvinc" -D UV_EXTERN= \
  -f "$uvinc/uv.h" -x c -n IT.HyperDHT.Native.Interop -l uv -m LibUvNative \
  -o "$out" -c file=multi codegen=latest \
  --traverse "$uvinc/uv.h" \
  -r uv_loop_t=uv_loop_s -r uv_async_t=uv_async_s -r uv_handle_t=uv_handle_s \
  -i uv_version -i uv_loop_size -i uv_loop_init -i uv_loop_close -i uv_run -i uv_stop \
  -i uv_handle_size -i uv_async_init -i uv_async_send -i uv_close -i uv_strerror -i uv_err_name \
  -i uv_run_mode -i uv_handle_type
