# Release-only ARM64 Windows triplet: dynamic CRT, libuv shared (one libuv copy shared with managed code),
# every other port (libsodium) static.
set(VCPKG_TARGET_ARCHITECTURE arm64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_BUILD_TYPE release)
# Control Flow Guard for every port (owner decision, docs/STATUS.md 8.7); native/scan-native.py enforces GUARD_CF.
set(VCPKG_C_FLAGS "/guard:cf")
set(VCPKG_CXX_FLAGS "/guard:cf")
set(VCPKG_LINKER_FLAGS "/guard:cf")

if(PORT STREQUAL "libuv")
    set(VCPKG_LIBRARY_LINKAGE dynamic)
else()
    set(VCPKG_LIBRARY_LINKAGE static)
endif()
