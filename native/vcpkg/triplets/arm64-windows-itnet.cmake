# Release-only ARM64 Windows triplet: dynamic CRT, libuv shared (one libuv copy shared with managed code),
# every other port (libsodium) static.
set(VCPKG_TARGET_ARCHITECTURE arm64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_BUILD_TYPE release)

if(PORT STREQUAL "libuv")
    set(VCPKG_LIBRARY_LINKAGE dynamic)
else()
    set(VCPKG_LIBRARY_LINKAGE static)
endif()
